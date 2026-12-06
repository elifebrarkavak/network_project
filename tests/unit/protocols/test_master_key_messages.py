"""The state machines of the Master Key protocol, driven in memory without a network.

`Started` and `Dance` run A and B up to message 1 or up to message 4 and keep the secrets that a
test needs to forge messages. `Dance.forge_message_4` builds message 4 from the documented
format, so the tests also check that format.
"""

import base64
from datetime import timedelta
from types import SimpleNamespace

import pytest
from certificate_builders import make_ca_certificate, make_client_certificate, now

from core.certificates.authority import CertificateAuthority
from core.certificates.constants import MAX_SUBJECT_ID_LENGTH
from core.certificates.exceptions import CertificateVerificationError
from core.certificates.requests import create_certificate_request
from core.crypto.aes import aes_gcm_encrypt
from core.crypto.constants import RSA_KEY_SIZE_BYTES, RSA_OAEP_MAX_PLAINTEXT_BYTES
from core.crypto.exceptions import InvalidInputError
from core.crypto.hashing import public_key_fingerprint
from core.crypto.randomness import generate_nonce, generate_symmetric_key
from core.crypto.rsa import rsa_decrypt, rsa_encrypt
from core.crypto.signatures import sign_message
from core.protocols.encoding import MAX_FIELD_SIZE_BYTES, encode_fields
from core.protocols.exceptions import MasterKeyExchangeError
from core.protocols.master_key_exchange import (
    AAD_PURPOSE,
    PROTOCOL_IDENTIFIER,
    PROTOCOL_VERSION,
    SIGNATURE_PURPOSE,
    HandshakeState,
    MasterKeyInitiator,
    MasterKeyResponder,
    MasterKeyResult,
)

CONTEXT_FIELDS = ("identifier", "version", "id_a", "id_b", "n1", "n2", "fp_a", "fp_b")
BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


@pytest.fixture(scope="module")
def pki(client_a_key, client_b_key, enrolled_clients):
    authority = CertificateAuthority(enrolled_clients)

    def issue(key, subject_id):
        return authority.issue_certificate(create_certificate_request(key, subject_id))

    return SimpleNamespace(
        ca=authority.certificate,
        cert_a=issue(client_a_key, "client-a"),
        cert_b=issue(client_b_key, "client-b"),
    )


def fingerprint(key):
    return bytes.fromhex(public_key_fingerprint(key.public_key()))


def decrypt(key, payload):
    return rsa_decrypt(key, base64.b64decode(payload["ciphertext"]))


def encrypt(public_key, plaintext):
    return {"ciphertext": base64.b64encode(rsa_encrypt(public_key, plaintext)).decode()}


def corrupt(payload, name, index=0):
    """Return a copy of the payload with one bit of one Base64 field flipped."""
    data = bytearray(base64.b64decode(payload[name]))
    data[index] ^= 1
    return {**payload, name: base64.b64encode(bytes(data)).decode()}


def resized(payload, size=None, extra=b""):
    data = base64.b64decode(payload["ciphertext"])[:size] + extra
    return {"ciphertext": base64.b64encode(data).decode()}


def not_canonical(payload):
    """The same bytes in a non-canonical Base64 form (the unused bits of the last character)."""
    text = payload["ciphertext"]
    assert text.endswith("==")
    changed = BASE64_ALPHABET[BASE64_ALPHABET.index(text[-3]) + 1]
    return {"ciphertext": text[:-3] + changed + "=="}


class Started:
    """A and B with message 1 created. B is still waiting for it."""

    def __init__(self, pki, a_key, b_key):
        self.a_key, self.b_key = a_key, b_key
        self.a = MasterKeyInitiator(a_key, pki.cert_a, pki.cert_b, pki.ca, "client-a", "client-b")
        self.b = MasterKeyResponder(b_key, pki.cert_b, pki.cert_a, pki.ca, "client-b", "client-a")
        self.m1 = self.a.create_message_1()
        self.n1 = decrypt(b_key, self.m1)[:32]


class Dance(Started):
    """A and B after messages 1 to 3, so message 4 is due."""

    def __init__(self, pki, a_key, b_key):
        super().__init__(pki, a_key, b_key)
        self.m2 = self.b.handle_message_1(self.m1)
        self.n2 = decrypt(a_key, self.m2)[32:64]
        self.m3 = self.a.handle_message_2(self.m2)
        self.b.handle_message_3(self.m3)

    def context(self, purpose, /, **overrides):
        values = {
            "identifier": PROTOCOL_IDENTIFIER,
            "version": bytes([PROTOCOL_VERSION]),
            "purpose": purpose,
            "id_a": b"client-a",
            "id_b": b"client-b",
            "n1": self.n1,
            "n2": self.n2,
            "fp_a": fingerprint(self.a_key),
            "fp_b": fingerprint(self.b_key),
        }
        values.update(overrides)
        return tuple(values.values())

    def forge_message_4(
        self,
        *,
        signed_key=None,
        signer=None,
        signed=None,
        aad=None,
        wrap_transport_key=None,
        corrupt_signature=False,
        package_suffix=b"",
    ):
        master_key, transport_key = generate_symmetric_key(), generate_symmetric_key()
        signed_context = self.context(SIGNATURE_PURPOSE, **(signed or {}))
        signature = sign_message(
            signer or self.a_key, encode_fields(*signed_context, signed_key or master_key)
        )
        if corrupt_signature:
            signature = bytes([signature[0] ^ 1]) + signature[1:]
        ciphertext = aes_gcm_encrypt(
            transport_key,
            master_key + signature + package_suffix,
            encode_fields(*self.context(AAD_PURPOSE, **(aad or {}))),
        )
        wrapped = rsa_encrypt(self.b_key.public_key(), wrap_transport_key or transport_key)
        return {
            "wrapped_key": base64.b64encode(wrapped).decode(),
            "ciphertext": base64.b64encode(ciphertext).decode(),
        }


@pytest.fixture
def started(pki, client_a_key, client_b_key):
    return Started(pki, client_a_key, client_b_key)


@pytest.fixture
def dance(pki, client_a_key, client_b_key):
    return Dance(pki, client_a_key, client_b_key)


def assert_failed(handshake):
    assert handshake.state is HandshakeState.FAILED
    assert handshake.master_key is None


# --- the successful run -------------------------------------------------------------------------


def test_both_sides_end_with_the_same_32_byte_master_key(dance):
    assert dance.a.state is HandshakeState.CHALLENGE_ANSWERED
    assert dance.b.state is HandshakeState.CHALLENGE_VERIFIED
    assert dance.a.master_key is None
    assert dance.b.master_key is None

    message_4 = dance.a.create_message_4()
    assert dance.a.state is HandshakeState.KEY_SENT  # sent, but not proven to be accepted
    dance.b.handle_message_4(message_4)

    assert dance.b.state is HandshakeState.KEY_ACCEPTED
    assert len(dance.a.master_key) == 32
    assert dance.a.master_key == dance.b.master_key


def test_every_handshake_uses_new_nonces_and_a_new_master_key(pki, client_a_key, client_b_key):
    first = Dance(pki, client_a_key, client_b_key)
    second = Dance(pki, client_a_key, client_b_key)
    first.b.handle_message_4(first.a.create_message_4())
    second.b.handle_message_4(second.a.create_message_4())

    assert first.n1 != second.n1
    assert first.n2 != second.n2
    assert first.a.master_key != second.a.master_key
    assert first.m1 != second.m1


def test_messages_have_the_documented_layout_and_sizes(dance, client_a_key, client_b_key):
    assert decrypt(client_b_key, dance.m1) == dance.n1 + b"client-a"
    assert decrypt(client_a_key, dance.m2) == dance.n1 + dance.n2 + b"client-b"
    assert decrypt(client_b_key, dance.m3) == dance.n2
    for payload in (dance.m1, dance.m2, dance.m3):
        assert set(payload) == {"ciphertext"}
        assert len(base64.b64decode(payload["ciphertext"])) == RSA_KEY_SIZE_BYTES

    message_4 = dance.a.create_message_4()
    transport_key = rsa_decrypt(client_b_key, base64.b64decode(message_4["wrapped_key"]))
    assert set(message_4) == {"wrapped_key", "ciphertext"}
    assert len(transport_key) == 32
    assert transport_key != dance.a.master_key  # the transport key is not the master key
    assert len(base64.b64decode(message_4["ciphertext"])) == 12 + 32 + 256 + 16


def test_a_message_4_built_from_the_documented_format_is_accepted(dance):
    dance.b.handle_message_4(dance.forge_message_4())

    assert dance.b.state is HandshakeState.KEY_ACCEPTED


def test_the_largest_identities_still_fit_into_one_oaep_block(
    outsider_key, client_a_key, client_b_key
):
    assert 2 * 32 + MAX_SUBJECT_ID_LENGTH <= RSA_OAEP_MAX_PLAINTEXT_BYTES
    ca = make_ca_certificate(outsider_key)
    id_a, id_b = "a" * MAX_SUBJECT_ID_LENGTH, "b" * MAX_SUBJECT_ID_LENGTH
    cert_a = make_client_certificate(ca, outsider_key, client_a_key, id_a)
    cert_b = make_client_certificate(ca, outsider_key, client_b_key, id_b)
    a = MasterKeyInitiator(client_a_key, cert_a, cert_b, ca, id_a, id_b)
    b = MasterKeyResponder(client_b_key, cert_b, cert_a, ca, id_b, id_a)

    b.handle_message_3(a.handle_message_2(b.handle_message_1(a.create_message_1())))
    b.handle_message_4(a.create_message_4())

    assert a.master_key == b.master_key


def test_the_signed_master_key_does_not_fit_into_one_oaep_block(client_b_key):
    with pytest.raises(InvalidInputError):
        rsa_encrypt(client_b_key.public_key(), bytes(32 + 256))


def test_the_result_does_not_show_the_key_when_it_is_printed():
    result = MasterKeyResult(b"\x01" * 32, HandshakeState.KEY_ACCEPTED, b"\x02" * 32)

    assert "master_key" not in repr(result)
    assert "KEY_ACCEPTED" in repr(result)


# --- nonces and identities ----------------------------------------------------------------------


def test_a_wrong_n1_in_message_2_is_rejected(started):
    forged = encrypt(started.a_key.public_key(), generate_nonce() * 2 + b"client-b")

    with pytest.raises(MasterKeyExchangeError, match="N1"):
        started.a.handle_message_2(forged)
    assert_failed(started.a)


@pytest.mark.parametrize("responder_id", [b"client-x", b"client-", b"client-bb", b""])
def test_a_wrong_responder_identity_in_message_2_is_rejected(started, responder_id):
    forged = encrypt(started.a_key.public_key(), started.n1 + generate_nonce() + responder_id)

    with pytest.raises(MasterKeyExchangeError):
        started.a.handle_message_2(forged)
    assert_failed(started.a)


@pytest.mark.parametrize(
    "plaintext_of",
    [
        lambda nonce: nonce + b"client-x",
        lambda nonce: nonce + b"client-",
        lambda nonce: nonce + b"client-aa",
        lambda nonce: nonce[:31] + b"client-a",
        lambda nonce: b"client-a",
        lambda nonce: nonce,
    ],
    ids=["other-id", "short-id", "long-id", "short-nonce", "no-nonce", "no-id"],
)
def test_a_wrong_initiator_identity_or_size_in_message_1_is_rejected(started, plaintext_of):
    forged = encrypt(started.b_key.public_key(), plaintext_of(generate_nonce()))

    with pytest.raises(MasterKeyExchangeError):
        started.b.handle_message_1(forged)
    assert_failed(started.b)


@pytest.mark.parametrize(
    "answer_of",
    [lambda n2: generate_nonce(), lambda n2: n2[:31], lambda n2: n2 + b"x", lambda n2: n2 * 2],
    ids=["other-nonce", "short", "long", "doubled"],
)
def test_a_wrong_n2_in_message_3_is_rejected(started, answer_of):
    m2 = started.b.handle_message_1(started.m1)
    n2 = decrypt(started.a_key, m2)[32:64]

    with pytest.raises(MasterKeyExchangeError):
        started.b.handle_message_3(encrypt(started.b_key.public_key(), answer_of(n2)))
    assert_failed(started.b)


# --- order, repetition and failure --------------------------------------------------------------


def test_the_responder_accepts_nothing_before_message_1(started, pki, client_b_key):
    b = MasterKeyResponder(client_b_key, pki.cert_b, pki.cert_a, pki.ca, "client-b", "client-a")

    with pytest.raises(MasterKeyExchangeError, match="out of order"):
        b.handle_message_3(encrypt(client_b_key.public_key(), generate_nonce()))
    assert_failed(b)

    b = MasterKeyResponder(client_b_key, pki.cert_b, pki.cert_a, pki.ca, "client-b", "client-a")
    with pytest.raises(MasterKeyExchangeError, match="out of order"):
        b.handle_message_4({"wrapped_key": "AA==", "ciphertext": "AA=="})
    assert_failed(b)


def test_the_initiator_cannot_skip_the_challenge(started):
    with pytest.raises(MasterKeyExchangeError, match="out of order"):
        started.a.create_message_4()
    assert_failed(started.a)


def test_the_initiator_cannot_answer_a_challenge_it_did_not_start(pki, client_a_key):
    a = MasterKeyInitiator(client_a_key, pki.cert_a, pki.cert_b, pki.ca, "client-a", "client-b")

    with pytest.raises(MasterKeyExchangeError, match="out of order"):
        a.handle_message_2(encrypt(client_a_key.public_key(), generate_nonce() * 2 + b"client-b"))
    assert_failed(a)


@pytest.mark.parametrize(
    "repeat",
    [
        lambda d: d.a.create_message_1(),
        lambda d: d.a.handle_message_2(d.m2),
        lambda d: d.a.create_message_4() and d.a.create_message_4(),
        lambda d: d.b.handle_message_1(d.m1),
        lambda d: d.b.handle_message_3(d.m3),
    ],
    ids=["a-message-1", "a-message-2", "a-message-4", "b-message-1", "b-message-3"],
)
def test_a_repeated_message_is_rejected(dance, repeat):
    with pytest.raises(MasterKeyExchangeError, match="out of order"):
        repeat(dance)


def test_a_failed_handshake_accepts_nothing_more_and_has_no_key(dance):
    message_4 = dance.forge_message_4()
    dance.b.abort()

    with pytest.raises(MasterKeyExchangeError):
        dance.b.handle_message_4(message_4)
    assert_failed(dance.b)


def test_abort_drops_the_key_of_a_finished_handshake(dance):
    dance.a.create_message_4()
    assert dance.a.master_key is not None

    dance.a.abort()

    assert_failed(dance.a)


# --- RSA ----------------------------------------------------------------------------------------


def test_a_message_encrypted_for_another_key_cannot_be_read(started, outsider_key):
    forged = encrypt(outsider_key.public_key(), generate_nonce() + b"client-a")

    with pytest.raises(MasterKeyExchangeError):
        started.b.handle_message_1(forged)
    assert_failed(started.b)


def test_a_private_key_that_does_not_belong_to_the_certificate_is_rejected(
    pki, client_b_key, outsider_key
):
    with pytest.raises(CertificateVerificationError, match="public key"):
        MasterKeyResponder(outsider_key, pki.cert_b, pki.cert_a, pki.ca, "client-b", "client-a")


def test_a_changed_rsa_ciphertext_in_message_1_is_rejected(started):
    with pytest.raises(MasterKeyExchangeError):
        started.b.handle_message_1(corrupt(started.m1, "ciphertext", 10))
    assert_failed(started.b)


def test_a_changed_rsa_ciphertext_in_message_2_is_rejected(started):
    m2 = started.b.handle_message_1(started.m1)

    with pytest.raises(MasterKeyExchangeError):
        started.a.handle_message_2(corrupt(m2, "ciphertext", 10))
    assert_failed(started.a)


def test_a_changed_rsa_ciphertext_in_message_3_is_rejected(started):
    m3 = started.a.handle_message_2(started.b.handle_message_1(started.m1))

    with pytest.raises(MasterKeyExchangeError):
        started.b.handle_message_3(corrupt(m3, "ciphertext", 10))
    assert_failed(started.b)


# --- message format -----------------------------------------------------------------------------

BAD_RSA_MESSAGES = {
    "missing-field": lambda good: {},
    "extra-field": lambda good: {**good, "extra": "AA=="},
    "wrong-field-name": lambda good: {"data": good["ciphertext"]},
    "not-base64": lambda good: {"ciphertext": "***"},
    "not-text": lambda good: {"ciphertext": 5},
    "not-canonical-base64": not_canonical,
    "empty": lambda good: {"ciphertext": ""},
    "too-short": lambda good: resized(good, size=255),
    "too-long": lambda good: resized(good, extra=b"\0"),
}


@pytest.mark.parametrize("make_bad", BAD_RSA_MESSAGES.values(), ids=BAD_RSA_MESSAGES)
def test_malformed_rsa_messages_are_rejected(started, make_bad):
    with pytest.raises(MasterKeyExchangeError):
        started.b.handle_message_1(make_bad(started.m1))
    assert_failed(started.b)


BAD_MESSAGES_4 = {
    "no-wrapped-key": lambda good: {"ciphertext": good["ciphertext"]},
    "no-ciphertext": lambda good: {"wrapped_key": good["wrapped_key"]},
    "extra-field": lambda good: {**good, "extra": "AA=="},
    "not-base64": lambda good: {**good, "wrapped_key": "***"},
    "not-text": lambda good: {**good, "ciphertext": 7},
    "short-wrapped-key": lambda good: {**good, "wrapped_key": "AAAA"},
    "empty-ciphertext": lambda good: {**good, "ciphertext": ""},
    "swapped-fields": lambda good: {
        "wrapped_key": good["ciphertext"],
        "ciphertext": good["wrapped_key"],
    },
}


@pytest.mark.parametrize("make_bad", BAD_MESSAGES_4.values(), ids=BAD_MESSAGES_4)
def test_malformed_message_4_is_rejected(dance, make_bad):
    with pytest.raises(MasterKeyExchangeError):
        dance.b.handle_message_4(make_bad(dance.a.create_message_4()))
    assert_failed(dance.b)


# --- message 4: hybrid encryption, signature and context ----------------------------------------


@pytest.mark.parametrize("index", [0, 11, 12, 100, 300, 315])
def test_a_changed_aes_gcm_nonce_ciphertext_or_tag_is_rejected(dance, index):
    with pytest.raises(MasterKeyExchangeError):
        dance.b.handle_message_4(corrupt(dance.a.create_message_4(), "ciphertext", index))
    assert_failed(dance.b)


def test_a_changed_wrapped_transport_key_is_rejected(dance):
    with pytest.raises(MasterKeyExchangeError):
        dance.b.handle_message_4(corrupt(dance.a.create_message_4(), "wrapped_key", 20))
    assert_failed(dance.b)


def test_a_transport_key_that_does_not_encrypt_the_package_is_rejected(dance):
    message_4 = dance.forge_message_4(wrap_transport_key=generate_symmetric_key())

    with pytest.raises(MasterKeyExchangeError):
        dance.b.handle_message_4(message_4)
    assert_failed(dance.b)


def test_a_transport_key_of_the_wrong_size_is_rejected(dance):
    message_4 = dance.forge_message_4(wrap_transport_key=generate_symmetric_key()[:16])

    with pytest.raises(MasterKeyExchangeError, match="transport key"):
        dance.b.handle_message_4(message_4)
    assert_failed(dance.b)


@pytest.mark.parametrize("field", CONTEXT_FIELDS)
def test_a_changed_aes_gcm_associated_data_is_rejected(dance, field):
    with pytest.raises(MasterKeyExchangeError):
        dance.b.handle_message_4(dance.forge_message_4(aad={field: b"changed"}))
    assert_failed(dance.b)


@pytest.mark.parametrize("field", CONTEXT_FIELDS)
def test_a_signature_over_another_context_is_rejected(dance, field):
    """Another protocol version, identity, nonce (session) or public key fingerprint."""
    with pytest.raises(MasterKeyExchangeError, match="signature"):
        dance.b.handle_message_4(dance.forge_message_4(signed={field: b"changed"}))
    assert_failed(dance.b)


def test_a_signature_for_another_purpose_is_rejected(dance):
    message_4 = dance.forge_message_4(signed={"purpose": AAD_PURPOSE})

    with pytest.raises(MasterKeyExchangeError, match="signature"):
        dance.b.handle_message_4(message_4)
    assert_failed(dance.b)


@pytest.mark.parametrize("signer_name", ["outsider_key", "client_b_key"])
def test_a_signature_of_another_key_is_rejected(dance, request, signer_name):
    message_4 = dance.forge_message_4(signer=request.getfixturevalue(signer_name))

    with pytest.raises(MasterKeyExchangeError, match="signature"):
        dance.b.handle_message_4(message_4)
    assert_failed(dance.b)


def test_a_changed_signature_is_rejected(dance):
    with pytest.raises(MasterKeyExchangeError, match="signature"):
        dance.b.handle_message_4(dance.forge_message_4(corrupt_signature=True))
    assert_failed(dance.b)


def test_a_master_key_that_is_not_the_signed_one_is_rejected(dance):
    message_4 = dance.forge_message_4(signed_key=generate_symmetric_key())

    with pytest.raises(MasterKeyExchangeError, match="signature"):
        dance.b.handle_message_4(message_4)
    assert_failed(dance.b)


@pytest.mark.parametrize("suffix", [b"\0", b"x" * 100], ids=["one-byte", "long"])
def test_a_package_of_the_wrong_size_is_rejected(dance, suffix):
    with pytest.raises(MasterKeyExchangeError, match="invalid size"):
        dance.b.handle_message_4(dance.forge_message_4(package_suffix=suffix))
    assert_failed(dance.b)


def test_message_4_of_another_session_is_rejected(pki, client_a_key, client_b_key):
    first = Dance(pki, client_a_key, client_b_key)
    second = Dance(pki, client_a_key, client_b_key)
    old_message_4 = first.a.create_message_4()

    with pytest.raises(MasterKeyExchangeError):
        second.b.handle_message_4(old_message_4)

    assert_failed(second.b)
    first.b.handle_message_4(old_message_4)  # in its own session it is still valid
    assert first.b.master_key == first.a.master_key


def test_message_4_cannot_be_accepted_twice(dance):
    message_4 = dance.a.create_message_4()
    dance.b.handle_message_4(message_4)

    with pytest.raises(MasterKeyExchangeError, match="out of order"):
        dance.b.handle_message_4(message_4)
    assert_failed(dance.b)


def test_handshakes_of_different_connections_share_no_state(pki, client_a_key, client_b_key):
    first = Dance(pki, client_a_key, client_b_key)
    second = Dance(pki, client_a_key, client_b_key)
    first.b.abort()

    second.b.handle_message_4(second.a.create_message_4())

    assert_failed(first.b)
    assert second.b.state is HandshakeState.KEY_ACCEPTED
    assert second.b.master_key == second.a.master_key


# --- certificates at the start of the handshake -------------------------------------------------


@pytest.mark.parametrize("missing", ["own", "peer", "ca"])
@pytest.mark.parametrize("initiator", [True, False], ids=["initiator", "responder"])
def test_the_protocol_does_not_start_without_the_certificate_exchange(
    pki, client_a_key, client_b_key, initiator, missing
):
    certificates = {"own": pki.cert_a, "peer": pki.cert_b, "ca": pki.ca}
    if initiator:
        role, key, own_id, peer_id = MasterKeyInitiator, client_a_key, "client-a", "client-b"
    else:
        role, key, own_id, peer_id = MasterKeyResponder, client_b_key, "client-b", "client-a"
        certificates["own"], certificates["peer"] = pki.cert_b, pki.cert_a
    certificates[missing] = None

    with pytest.raises(MasterKeyExchangeError, match="certificate exchange"):
        role(key, certificates["own"], certificates["peer"], certificates["ca"], own_id, peer_id)


def test_expired_certificates_stop_the_handshake_before_it_starts(
    outsider_key, client_a_key, client_b_key
):
    ca = make_ca_certificate(outsider_key)
    old = {"not_before": now() - timedelta(days=60), "not_after": now() - timedelta(days=30)}
    expired_a = make_client_certificate(ca, outsider_key, client_a_key, "client-a", **old)
    expired_b = make_client_certificate(ca, outsider_key, client_b_key, "client-b", **old)
    valid_a = make_client_certificate(ca, outsider_key, client_a_key, "client-a")
    valid_b = make_client_certificate(ca, outsider_key, client_b_key, "client-b")

    with pytest.raises(CertificateVerificationError, match="expired"):
        MasterKeyInitiator(client_a_key, expired_a, valid_b, ca, "client-a", "client-b")
    with pytest.raises(CertificateVerificationError, match="expired"):
        MasterKeyInitiator(client_a_key, valid_a, expired_b, ca, "client-a", "client-b")
    with pytest.raises(CertificateVerificationError, match="expired"):
        MasterKeyResponder(client_b_key, valid_b, expired_a, ca, "client-b", "client-a")


@pytest.mark.parametrize("case", ["peer-id", "own-id", "other-ca"])
def test_certificates_that_do_not_fit_the_identities_or_the_ca_are_rejected(
    pki, case, client_a_key, outsider_key
):
    ca, own_id, peer_id = pki.ca, "client-a", "client-b"
    if case == "peer-id":
        peer_id = "client-x"
    elif case == "own-id":
        own_id = "client-x"
    else:
        ca = make_ca_certificate(outsider_key)

    with pytest.raises(CertificateVerificationError):
        MasterKeyInitiator(client_a_key, pki.cert_a, pki.cert_b, ca, own_id, peer_id)


# --- shared helpers -----------------------------------------------------------------------------


def test_field_encoding_is_unambiguous_and_deterministic():
    assert encode_fields(b"ab", b"c") == b"\x00\x02ab\x00\x01c"
    assert encode_fields(b"ab", b"c") != encode_fields(b"a", b"bc")
    assert encode_fields() == b""
    assert encode_fields(b"x") == encode_fields(b"x")


@pytest.mark.parametrize("field", ["text", None, 5, b"x" * (MAX_FIELD_SIZE_BYTES + 1)])
def test_field_encoding_rejects_invalid_fields(field):
    with pytest.raises(InvalidInputError):
        encode_fields(b"ok", field)
