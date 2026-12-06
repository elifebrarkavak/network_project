"""The state machines of the Session Key protocol, driven in memory without a network.

`Exchange` runs a Master Key handshake and then messages 1 and 2, and keeps what a test needs to
forge messages. `forge_message_2` and `forge_message_3` build messages from the documented format,
so the tests also check that format (fields, associated data and f(N) = SHA-256).
"""

import base64
import hashlib

import pytest
from certificate_builders import make_ca_certificate, make_client_certificate

from core.crypto.aes import aes_gcm_decrypt, aes_gcm_encrypt
from core.crypto.exceptions import InvalidInputError
from core.crypto.randomness import generate_nonce, generate_symmetric_key
from core.protocols import master_key_exchange
from core.protocols.encoding import decode_fields, encode_fields
from core.protocols.exceptions import SessionKeyExchangeError
from core.protocols.master_key_exchange import (
    HandshakeState,
    MasterKeyInitiator,
    MasterKeyResponder,
    MasterKeyResult,
)
from core.protocols.session_key_exchange import (
    CONFIRMATION_MESSAGE,
    INITIATOR_TO_RESPONDER,
    PROTOCOL_IDENTIFIER,
    PROTOCOL_VERSION,
    RESPONDER_TO_INITIATOR,
    RESPONSE_MESSAGE,
    EstablishedKeys,
    SessionKeyInitiator,
    SessionKeyResponder,
    SessionKeyResult,
    SessionKeyState,
    nonce_function,
)

AAD_FIELDS = ("identifier", "version", "message", "direction", "id_a", "id_b", "context")


@pytest.fixture(scope="module")
def certificates(client_a_key, client_b_key, outsider_key):
    ca = make_ca_certificate(outsider_key)
    return (
        ca,
        make_client_certificate(ca, outsider_key, client_a_key, "client-a"),
        make_client_certificate(ca, outsider_key, client_b_key, "client-b"),
    )


@pytest.fixture
def master_keys(certificates, client_a_key, client_b_key):
    """A function that runs a Master Key handshake in memory and returns the results of A and B."""
    ca, cert_a, cert_b = certificates

    def run():
        a = MasterKeyInitiator(client_a_key, cert_a, cert_b, ca, "client-a", "client-b")
        b = MasterKeyResponder(client_b_key, cert_b, cert_a, ca, "client-b", "client-a")
        b.handle_message_3(a.handle_message_2(b.handle_message_1(a.create_message_1())))
        b.handle_message_4(a.create_message_4())
        return (
            MasterKeyResult(a.master_key, a.state, a.handshake_context),
            MasterKeyResult(b.master_key, b.state, b.handshake_context),
        )

    return run


def b64(data):
    return base64.b64encode(data).decode()


def unb64(payload, name="ciphertext"):
    return base64.b64decode(payload[name])


def corrupt(payload, index):
    data = bytearray(unb64(payload))
    data[index] ^= 1
    return {"ciphertext": b64(bytes(data))}


class Exchange:
    """A and B after messages 1 and 2: A holds Ks, and message 3 is due."""

    def __init__(self, master_keys, *, with_message_2=True, results=None):
        self.mk_a, self.mk_b = results or master_keys()
        self.km = self.mk_a.master_key
        self.a = SessionKeyInitiator(self.mk_a, "client-a", "client-b")
        self.b = SessionKeyResponder(self.mk_b, "client-b", "client-a")
        self.m1 = self.a.create_message_1()
        self.n1 = base64.b64decode(self.m1["nonce"])
        self.context = self.mk_a.handshake_context
        if with_message_2:
            self.m2 = self.b.handle_message_1(self.m1)
            plaintext = aes_gcm_decrypt(self.km, unb64(self.m2), self.aad(RESPONSE_MESSAGE))
            self.ks, _, _, _, self.n2 = decode_fields(plaintext, 5)

    def aad(self, message, /, *nonces, **overrides):
        direction = (
            RESPONDER_TO_INITIATOR if message == RESPONSE_MESSAGE else INITIATOR_TO_RESPONDER
        )
        values = {
            "identifier": PROTOCOL_IDENTIFIER,
            "version": bytes([PROTOCOL_VERSION]),
            "message": message,
            "direction": direction,
            "id_a": b"client-a",
            "id_b": b"client-b",
            "context": self.context,
        }
        values.update(overrides)
        return encode_fields(*values.values(), *(nonces or (self.n1,)))

    def forge_message_2(self, *, key=None, fields=None, aad_nonces=None, **aad):
        """Message 2 from the documented format. `fields` replaces the five encrypted fields."""
        if fields is None:
            fields = [self.ks, b"client-a", b"client-b", nonce_function(self.n1), self.n2]
        blob = aes_gcm_encrypt(
            self.km if key is None else key,
            encode_fields(*fields),
            self.aad(RESPONSE_MESSAGE, *(aad_nonces or ()), **aad),
        )
        return {"ciphertext": b64(blob)}

    def forge_message_3(self, *, key=None, value=None, aad_nonces=None, **aad):
        blob = aes_gcm_encrypt(
            self.ks if key is None else key,
            nonce_function(self.n2) if value is None else value,
            self.aad(CONFIRMATION_MESSAGE, *(aad_nonces or (self.n1, self.n2)), **aad),
        )
        return {"ciphertext": b64(blob)}


@pytest.fixture
def exchange(master_keys):
    return Exchange(master_keys)


@pytest.fixture
def started(master_keys):
    """A after message 1 (B has not seen it yet)."""
    return Exchange(master_keys, with_message_2=False)


def assert_failed(handshake):
    assert handshake.state is SessionKeyState.FAILED
    assert handshake.session_key is None


# --- the successful run -------------------------------------------------------------------------


def test_both_sides_end_with_the_same_32_byte_session_key_that_is_not_the_master_key(exchange):
    assert exchange.b.state is SessionKeyState.KEY_SENT
    exchange.a.handle_message_2(exchange.m2)
    assert exchange.a.state is SessionKeyState.KEY_RECEIVED
    assert exchange.a.session_key is None  # accepted, but not yet confirmed to B
    message_3 = exchange.a.create_message_3()
    assert exchange.a.state is SessionKeyState.CONFIRMATION_SENT  # sent, not proven accepted
    assert exchange.b.session_key is None

    exchange.b.handle_message_3(message_3)

    assert exchange.b.state is SessionKeyState.KEY_ACCEPTED
    assert len(exchange.a.session_key) == 32
    assert exchange.a.session_key == exchange.b.session_key == exchange.ks
    assert exchange.a.session_key != exchange.km


def test_every_handshake_uses_new_nonces_and_a_new_session_key(master_keys):
    first, second = Exchange(master_keys), Exchange(master_keys)

    assert first.n1 != second.n1
    assert first.n2 != second.n2
    assert first.ks != second.ks


def test_the_same_master_key_gives_a_new_session_key_for_every_handshake(master_keys):
    first = Exchange(master_keys)
    second = Exchange(master_keys, results=(first.mk_a, first.mk_b))

    assert first.km == second.km
    assert first.ks != second.ks
    assert (first.n1, first.n2) != (second.n1, second.n2)


def test_f_is_sha256_and_the_messages_have_the_documented_layout(exchange):
    assert nonce_function(exchange.n1) == hashlib.sha256(exchange.n1).digest()
    assert exchange.m1 == {"initiator_id": "client-a", "nonce": b64(exchange.n1)}  # in clear text
    assert len(exchange.n1) == len(exchange.n2) == len(exchange.ks) == 32
    plaintext = aes_gcm_decrypt(exchange.km, unb64(exchange.m2), exchange.aad(RESPONSE_MESSAGE))
    assert decode_fields(plaintext, 5) == [
        exchange.ks,
        b"client-a",
        b"client-b",
        hashlib.sha256(exchange.n1).digest(),
        exchange.n2,
    ]
    assert set(exchange.m2) == {"ciphertext"}
    assert len(unb64(exchange.m2)) == 12 + len(plaintext) + 16


def test_messages_built_from_the_documented_format_are_accepted(exchange):
    exchange.a.handle_message_2(exchange.forge_message_2())
    exchange.b.handle_message_3(exchange.forge_message_3())

    assert exchange.a.state is SessionKeyState.KEY_RECEIVED
    assert exchange.b.state is SessionKeyState.KEY_ACCEPTED


def test_message_3_carries_f_of_n2_under_the_session_key(exchange):
    exchange.a.handle_message_2(exchange.m2)
    message_3 = exchange.a.create_message_3()

    value = aes_gcm_decrypt(
        exchange.ks, unb64(message_3), exchange.aad(CONFIRMATION_MESSAGE, exchange.n1, exchange.n2)
    )

    assert value == hashlib.sha256(exchange.n2).digest()


def test_results_do_not_show_the_keys_when_they_are_printed(master_keys):
    result_a, _ = master_keys()
    session = SessionKeyResult(b"\x07" * 32, SessionKeyState.KEY_ACCEPTED)
    text = repr(EstablishedKeys(result_a, session)) + repr(session)

    for secret in (result_a.master_key, result_a.handshake_context, session.session_key):
        assert repr(secret) not in text and secret.hex() not in text
    assert "KEY_ACCEPTED" in text


# --- the Master Key handshake is required -------------------------------------------------------


def test_the_master_key_handshake_gives_both_sides_the_same_context(master_keys):
    result_a, result_b = master_keys()
    other_a, _ = master_keys()

    assert len(result_a.handshake_context) == 32
    assert result_a.handshake_context == result_b.handshake_context
    assert result_a.handshake_context != other_a.handshake_context
    assert result_a.handshake_context != result_a.master_key


@pytest.mark.parametrize("role", ["initiator", "responder"])
def test_the_protocol_needs_a_finished_master_key_handshake_of_the_right_role(master_keys, role):
    result_a, result_b = master_keys()
    wrong = result_b if role == "initiator" else result_a
    right = result_a if role == "initiator" else result_b
    constructor = SessionKeyInitiator if role == "initiator" else SessionKeyResponder
    own, peer = ("client-a", "client-b") if role == "initiator" else ("client-b", "client-a")
    bad_results = [
        None,
        wrong,
        MasterKeyResult(right.master_key, HandshakeState.FAILED, right.handshake_context),
        MasterKeyResult(right.master_key[:16], right.state, right.handshake_context),
        MasterKeyResult(right.master_key, right.state, b""),
        MasterKeyResult(None, right.state, right.handshake_context),
        (right.master_key, right.state, right.handshake_context),
    ]

    for bad in bad_results:
        with pytest.raises(SessionKeyExchangeError, match="finished master key handshake"):
            constructor(bad, own, peer)
    constructor(right, own, peer)


@pytest.mark.parametrize("own_id, peer_id", [("bad id", "client-b"), ("client-a", ""), (None, "x")])
def test_invalid_client_ids_are_rejected(master_keys, own_id, peer_id):
    result_a, _ = master_keys()

    with pytest.raises(SessionKeyExchangeError, match="IDs"):
        SessionKeyInitiator(result_a, own_id, peer_id)


# --- message 1: the request of A ----------------------------------------------------------------


@pytest.mark.parametrize(
    "make_bad",
    [
        lambda good: {"initiator_id": "client-x", "nonce": good["nonce"]},
        lambda good: {"initiator_id": "client-a ", "nonce": good["nonce"]},
        lambda good: {"initiator_id": 5, "nonce": good["nonce"]},
        lambda good: {"initiator_id": None, "nonce": good["nonce"]},
        lambda good: {"initiator_id": "client-b", "nonce": good["nonce"]},
        lambda good: {"initiator_id": "client-a", "nonce": b64(generate_nonce()[:31])},
        lambda good: {"initiator_id": "client-a", "nonce": b64(generate_nonce() + b"\0")},
        lambda good: {"initiator_id": "client-a", "nonce": b64(b"")},
        lambda good: {"initiator_id": "client-a", "nonce": "***"},
        lambda good: {"initiator_id": "client-a", "nonce": 7},
        lambda good: {"initiator_id": "client-a"},
        lambda good: {"nonce": good["nonce"]},
        lambda good: {**good, "extra": "x"},
        lambda good: {},
    ],
    ids=[
        "other-id",
        "id-with-space",
        "id-not-text",
        "id-none",
        "id-of-the-responder",
        "short-nonce",
        "long-nonce",
        "empty-nonce",
        "not-base64",
        "nonce-not-text",
        "no-nonce",
        "no-id",
        "extra-field",
        "empty",
    ],
)
def test_a_bad_request_is_rejected_by_the_responder(started, make_bad):
    with pytest.raises(SessionKeyExchangeError):
        started.b.handle_message_1(make_bad(started.m1))
    assert_failed(started.b)


def test_a_replayed_request_gets_an_answer_that_only_the_master_key_holder_can_use(master_keys):
    """Message 1 is clear text, so anybody can send it again. The answer is useless without Km."""
    first = Exchange(master_keys)
    second = Exchange(master_keys, with_message_2=False)

    answer = second.b.handle_message_1(first.m1)  # B of session 2 answers message 1 of session 1

    assert unb64(answer) != unb64(first.m2)
    with pytest.raises(SessionKeyExchangeError):
        first.a.handle_message_2(answer)  # A of session 1 cannot read it
    assert_failed(first.a)


# --- message 2: keys, identities, nonces and the associated data --------------------------------


def test_the_wrong_master_key_cannot_open_message_2(exchange):
    with pytest.raises(SessionKeyExchangeError):
        exchange.a.handle_message_2(exchange.forge_message_2(key=generate_symmetric_key()))
    assert_failed(exchange.a)


def test_a_wrong_f_of_n1_is_rejected(exchange):
    fields = [exchange.ks, b"client-a", b"client-b", nonce_function(generate_nonce()), exchange.n2]

    with pytest.raises(SessionKeyExchangeError, match="f\\(N1\\)"):
        exchange.a.handle_message_2(exchange.forge_message_2(fields=fields))
    assert_failed(exchange.a)


def test_n1_itself_instead_of_f_of_n1_is_rejected(exchange):
    fields = [exchange.ks, b"client-a", b"client-b", exchange.n1, exchange.n2]

    with pytest.raises(SessionKeyExchangeError, match="f\\(N1\\)"):
        exchange.a.handle_message_2(exchange.forge_message_2(fields=fields))


@pytest.mark.parametrize(
    "ids, expected",
    [
        ((b"client-x", b"client-b"), "own identity"),
        ((b"client-b", b"client-a"), "own identity"),
        ((b"client-a", b"client-x"), "responder identity"),
        ((b"client-a", b"client-a"), "responder identity"),
        ((b"", b"client-b"), "own identity"),
    ],
)
def test_a_wrong_identity_in_message_2_is_rejected(exchange, ids, expected):
    fields = [exchange.ks, *ids, nonce_function(exchange.n1), exchange.n2]

    with pytest.raises(SessionKeyExchangeError, match=expected):
        exchange.a.handle_message_2(exchange.forge_message_2(fields=fields))
    assert_failed(exchange.a)


def test_a_session_key_that_is_the_master_key_is_rejected(exchange):
    fields = [exchange.km, b"client-a", b"client-b", nonce_function(exchange.n1), exchange.n2]

    with pytest.raises(SessionKeyExchangeError, match="must not be the master key"):
        exchange.a.handle_message_2(exchange.forge_message_2(fields=fields))
    assert_failed(exchange.a)


@pytest.mark.parametrize(
    "index, size", [(0, 31), (0, 33), (3, 31), (4, 31), (4, 33)], ids=lambda value: str(value)
)
def test_fields_of_the_wrong_size_in_message_2_are_rejected(exchange, index, size):
    fields = [exchange.ks, b"client-a", b"client-b", nonce_function(exchange.n1), exchange.n2]
    fields[index] = bytes(size)

    with pytest.raises(SessionKeyExchangeError, match="invalid size"):
        exchange.a.handle_message_2(exchange.forge_message_2(fields=fields))


@pytest.mark.parametrize("count", [0, 4, 6])
def test_message_2_with_too_few_or_too_many_fields_is_rejected(exchange, count):
    fields = [exchange.ks, b"client-a", b"client-b", nonce_function(exchange.n1), exchange.n2]
    fields = (fields + [b"extra"])[:count] if count > 5 else fields[:count]

    with pytest.raises(SessionKeyExchangeError):
        exchange.a.handle_message_2(exchange.forge_message_2(fields=fields))
    assert_failed(exchange.a)


@pytest.mark.parametrize("index", [0, 5, 11, 12, 60, 100, -1, -16], ids=lambda i: f"byte-{i}")
def test_a_changed_nonce_ciphertext_or_tag_of_message_2_is_rejected(exchange, index):
    with pytest.raises(SessionKeyExchangeError):
        exchange.a.handle_message_2(corrupt(exchange.m2, index))
    assert_failed(exchange.a)


@pytest.mark.parametrize("field", AAD_FIELDS)
def test_changed_associated_data_of_message_2_is_rejected(exchange, field):
    with pytest.raises(SessionKeyExchangeError):
        exchange.a.handle_message_2(exchange.forge_message_2(**{field: b"changed"}))
    assert_failed(exchange.a)


def test_the_associated_data_of_message_2_is_bound_to_n1(exchange):
    """N2 cannot be part of it: A does not know N2 before it has decrypted message 2."""
    with pytest.raises(SessionKeyExchangeError):
        exchange.a.handle_message_2(exchange.forge_message_2(aad_nonces=[generate_nonce()]))
    assert_failed(exchange.a)


@pytest.mark.parametrize(
    "changes",
    [
        {"message": CONFIRMATION_MESSAGE, "direction": INITIATOR_TO_RESPONDER},
        {"identifier": master_key_exchange.PROTOCOL_IDENTIFIER},
    ],
    ids=["purpose-of-message-3", "master-key-protocol"],
)
def test_message_2_cannot_carry_the_associated_data_of_another_message_or_protocol(
    exchange, changes
):
    with pytest.raises(SessionKeyExchangeError):
        exchange.a.handle_message_2(exchange.forge_message_2(**changes))
    assert_failed(exchange.a)


@pytest.mark.parametrize(
    "make_bad",
    [
        lambda good: {},
        lambda good: {**good, "extra": "AA=="},
        lambda good: {"data": good["ciphertext"]},
        lambda good: {"ciphertext": "***"},
        lambda good: {"ciphertext": 5},
        lambda good: {"ciphertext": ""},
        lambda good: {"ciphertext": b64(unb64(good)[:27])},
        lambda good: {"ciphertext": good["ciphertext"][:-1]},
    ],
    ids=[
        "empty",
        "extra-field",
        "wrong-name",
        "not-base64",
        "not-text",
        "no-data",
        "shorter-than-nonce-and-tag",
        "bad-padding",
    ],
)
def test_malformed_message_2_is_rejected(exchange, make_bad):
    with pytest.raises(SessionKeyExchangeError):
        exchange.a.handle_message_2(make_bad(exchange.m2))
    assert_failed(exchange.a)


def test_message_2_of_an_earlier_session_is_rejected(master_keys):
    first, second = Exchange(master_keys), Exchange(master_keys)

    with pytest.raises(SessionKeyExchangeError):
        second.a.handle_message_2(first.m2)
    assert_failed(second.a)
    first.a.handle_message_2(first.m2)  # in its own session it is still valid


def test_message_2_of_an_earlier_request_on_the_same_master_key_is_rejected(master_keys):
    """The same Km and the same context, but another N1: the associated data does not match."""
    first = Exchange(master_keys)
    second = Exchange(master_keys, results=(first.mk_a, first.mk_b))

    with pytest.raises(SessionKeyExchangeError):
        second.a.handle_message_2(first.m2)
    assert_failed(second.a)


def test_the_handshake_context_of_the_master_key_protocol_separates_the_sessions(exchange):
    """Same Km, but B belongs to another Master Key handshake: A cannot read its message 2."""
    other_b = MasterKeyResult(exchange.km, HandshakeState.KEY_ACCEPTED, bytes(32))
    b = SessionKeyResponder(other_b, "client-b", "client-a")
    a = SessionKeyInitiator(exchange.mk_a, "client-a", "client-b")

    with pytest.raises(SessionKeyExchangeError):
        a.handle_message_2(b.handle_message_1(a.create_message_1()))
    assert_failed(a)


# --- message 3: the proof that A holds Ks -------------------------------------------------------


def test_a_wrong_session_key_in_message_3_is_rejected(exchange):
    with pytest.raises(SessionKeyExchangeError):
        exchange.b.handle_message_3(exchange.forge_message_3(key=generate_symmetric_key()))
    assert_failed(exchange.b)


def test_the_master_key_cannot_replace_the_session_key_in_message_3(exchange):
    with pytest.raises(SessionKeyExchangeError):
        exchange.b.handle_message_3(exchange.forge_message_3(key=exchange.km))
    assert_failed(exchange.b)


@pytest.mark.parametrize(
    "value",
    [
        nonce_function(generate_nonce()),
        generate_nonce(),
        b"",
        b"x" * 31,
        b"x" * 33,
    ],
    ids=["f-of-other-nonce", "other-nonce", "empty", "short", "long"],
)
def test_a_wrong_value_in_message_3_is_rejected(exchange, value):
    with pytest.raises(SessionKeyExchangeError):
        exchange.b.handle_message_3(exchange.forge_message_3(value=value))
    assert_failed(exchange.b)


def test_n2_instead_of_f_of_n2_in_message_3_is_rejected(exchange):
    with pytest.raises(SessionKeyExchangeError, match="f\\(N2\\)"):
        exchange.b.handle_message_3(exchange.forge_message_3(value=exchange.n2))


@pytest.mark.parametrize("index", [0, 11, 12, 40, -1, -16], ids=lambda i: f"byte-{i}")
def test_a_changed_nonce_ciphertext_or_tag_of_message_3_is_rejected(exchange, index):
    with pytest.raises(SessionKeyExchangeError):
        exchange.b.handle_message_3(corrupt(exchange.forge_message_3(), index))
    assert_failed(exchange.b)


@pytest.mark.parametrize("field", AAD_FIELDS)
def test_changed_associated_data_of_message_3_is_rejected(exchange, field):
    with pytest.raises(SessionKeyExchangeError):
        exchange.b.handle_message_3(exchange.forge_message_3(**{field: b"changed"}))
    assert_failed(exchange.b)


@pytest.mark.parametrize(
    "nonces",
    [lambda e: (e.n1,), lambda e: (e.n2, e.n1), lambda e: (e.n1, generate_nonce())],
    ids=["only-n1", "swapped", "other-n2"],
)
def test_the_associated_data_of_message_3_is_bound_to_n1_and_n2(exchange, nonces):
    with pytest.raises(SessionKeyExchangeError):
        exchange.b.handle_message_3(exchange.forge_message_3(aad_nonces=nonces(exchange)))


def test_message_3_cannot_use_the_purpose_and_direction_of_message_2(exchange):
    forged = exchange.forge_message_3(message=RESPONSE_MESSAGE, direction=RESPONDER_TO_INITIATOR)

    with pytest.raises(SessionKeyExchangeError):
        exchange.b.handle_message_3(forged)


@pytest.mark.parametrize(
    "make_bad",
    [
        lambda good: {},
        lambda good: {**good, "extra": "AA=="},
        lambda good: {"ciphertext": "***"},
        lambda good: {"ciphertext": 5},
        lambda good: {"ciphertext": ""},
        lambda good: {"ciphertext": b64(unb64(good)[:20])},
    ],
    ids=["empty", "extra-field", "not-base64", "not-text", "no-data", "short"],
)
def test_malformed_message_3_is_rejected(exchange, make_bad):
    with pytest.raises(SessionKeyExchangeError):
        exchange.b.handle_message_3(make_bad(exchange.forge_message_3()))
    assert_failed(exchange.b)


def test_message_3_of_an_earlier_session_is_rejected(master_keys):
    first, second = Exchange(master_keys), Exchange(master_keys)

    with pytest.raises(SessionKeyExchangeError):
        second.b.handle_message_3(first.forge_message_3())
    assert_failed(second.b)


def test_message_3_of_an_earlier_session_on_the_same_master_key_is_rejected(master_keys):
    first = Exchange(master_keys)
    second = Exchange(master_keys, results=(first.mk_a, first.mk_b))

    with pytest.raises(SessionKeyExchangeError):
        second.b.handle_message_3(first.forge_message_3())
    assert_failed(second.b)


# --- order, repetition and failure --------------------------------------------------------------


def test_the_responder_accepts_nothing_before_message_1(exchange):
    b = SessionKeyResponder(exchange.mk_b, "client-b", "client-a")

    with pytest.raises(SessionKeyExchangeError, match="out of order"):
        b.handle_message_3(exchange.forge_message_3())
    assert_failed(b)


def test_the_initiator_cannot_skip_ahead(started):
    with pytest.raises(SessionKeyExchangeError, match="out of order"):
        started.a.create_message_3()
    assert_failed(started.a)


def test_the_initiator_cannot_read_message_2_before_it_sent_message_1(exchange):
    a = SessionKeyInitiator(exchange.mk_a, "client-a", "client-b")

    with pytest.raises(SessionKeyExchangeError, match="out of order"):
        a.handle_message_2(exchange.m2)
    assert_failed(a)


@pytest.mark.parametrize(
    "repeat",
    [
        lambda e: e.a.create_message_1(),
        lambda e: e.a.handle_message_2(e.m2),
        lambda e: e.a.create_message_3(),
        lambda e: e.b.handle_message_1(e.m1),
        lambda e: e.b.handle_message_3(e.forge_message_3()),
    ],
    ids=["a-message-1", "a-message-2", "a-message-3", "b-message-1", "b-message-3"],
)
def test_a_repeated_message_is_rejected(exchange, repeat):
    exchange.a.handle_message_2(exchange.m2)
    message_3 = exchange.a.create_message_3()
    exchange.b.handle_message_3(message_3)

    with pytest.raises(SessionKeyExchangeError, match="out of order"):
        repeat(exchange)


def test_a_failed_handshake_accepts_nothing_more_and_has_no_key(exchange):
    exchange.b.abort()

    with pytest.raises(SessionKeyExchangeError):
        exchange.b.handle_message_3(exchange.forge_message_3())
    assert_failed(exchange.b)


def test_abort_drops_the_key_of_a_finished_handshake(exchange):
    exchange.a.handle_message_2(exchange.m2)
    exchange.a.create_message_3()
    assert exchange.a.session_key is not None

    exchange.a.abort()

    assert_failed(exchange.a)


def test_handshakes_of_different_connections_share_no_state(master_keys):
    first, second = Exchange(master_keys), Exchange(master_keys)
    first.b.abort()

    second.a.handle_message_2(second.m2)
    second.b.handle_message_3(second.a.create_message_3())

    assert_failed(first.b)
    assert second.b.state is SessionKeyState.KEY_ACCEPTED
    assert second.b.session_key == second.a.session_key == second.ks


# --- helpers ------------------------------------------------------------------------------------


def test_decoding_is_the_inverse_of_encoding():
    fields = [b"", b"a", bytes(300)]

    assert decode_fields(encode_fields(*fields), 3) == fields


@pytest.mark.parametrize(
    "data, count",
    [
        (b"", 1),
        (b"\x00", 1),
        (b"\x00\x05abc", 1),
        (b"\x00\x01a\x00\x01b", 1),
        (b"\x00\x01a", 2),
        (b"\x00\x01a\x00", 2),
        ("text", 1),
    ],
)
def test_decoding_rejects_missing_or_extra_bytes(data, count):
    with pytest.raises(InvalidInputError):
        decode_fields(data, count)
