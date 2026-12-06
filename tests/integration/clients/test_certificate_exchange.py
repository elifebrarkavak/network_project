from datetime import timedelta
from types import SimpleNamespace

import pytest
from certificate_builders import make_ca_certificate, make_client_certificate, now
from client_lab import Lab, Results

from apps.certificate_authority.settings import SettingsError
from apps.client_common.service import Client
from core.certificates.exceptions import (
    CertificateError,
    CertificateExchangeError,
    CertificateRequestError,
    CertificateVerificationError,
    EnrollmentError,
)
from core.certificates.serialization import certificate_to_der
from core.certificates.validation import parse_certificate_request
from core.crypto.hashing import public_key_fingerprint
from core.networking.exceptions import (
    ConnectionClosedError,
    NetworkError,
    NetworkTimeoutError,
)
from core.networking.messages import b64_encode
from core.protocols.certificate_exchange import CERTIFICATE_EXCHANGE
from core.protocols.certificate_request import CERTIFICATE_RESPONSE, csr_from_request

SHORT_TIMEOUT_SECONDS = 0.3


@pytest.fixture
def lab(tmp_path, start_ca):
    lab = Lab(tmp_path, start_ca)
    yield lab
    for responder in lab.responders:
        responder.shutdown()


def subject_of(certificate):
    return certificate.subject.rfc4514_string()


def test_both_clients_obtain_certificates_for_their_own_keys(lab):
    lab.obtain_certificates()

    assert (subject_of(lab.a.certificate), subject_of(lab.b.certificate)) == (
        "CN=client-a",
        "CN=client-b",
    )
    for client in (lab.a, lab.b):
        assert public_key_fingerprint(client.certificate.public_key()) == client.fingerprint
        client.certificate.verify_directly_issued_by(lab.authority.certificate)
    assert lab.a.certificate.serial_number != lab.b.certificate.serial_number


def test_certificates_are_exchanged_and_verified_in_both_directions(lab):
    lab.obtain_certificates()
    results = Results()
    lab.start_responder(results)

    peer_of_a = lab.a.exchange_with_peer()
    peer_of_b = results.first()

    assert subject_of(peer_of_a) == "CN=client-b"
    assert subject_of(peer_of_b) == "CN=client-a"
    assert public_key_fingerprint(lab.a.peer_public_key) == lab.b.fingerprint
    assert public_key_fingerprint(lab.b.peer_public_key) == lab.a.fingerprint
    assert lab.a.peer_certificate == lab.b.certificate
    assert lab.b.peer_certificate == lab.a.certificate


def test_the_responder_answers_only_after_it_has_received_the_certificate_of_a(lab, connect):
    lab.obtain_certificates()
    responder = lab.start_responder()
    silent = connect(responder, timeout=SHORT_TIMEOUT_SECONDS)

    with pytest.raises(NetworkTimeoutError):
        silent.receive_message()

    initiator = connect(responder)
    initiator.send_message(
        CERTIFICATE_EXCHANGE, {"certificate": b64_encode(certificate_to_der(lab.a.certificate))}
    )
    reply = initiator.receive_message()
    assert reply.type == CERTIFICATE_EXCHANGE
    assert reply.payload == {"certificate": b64_encode(certificate_to_der(lab.b.certificate))}


def test_the_initiator_rejects_a_peer_with_an_unexpected_identity(lab):
    lab.obtain_certificates()
    lab.start_responder(Results())
    lab.configure(lab.a, expected_peer_id="client-x")

    with pytest.raises(CertificateVerificationError, match="subject ID"):
        lab.a.exchange_with_peer()
    assert lab.a.peer_certificate is None


def test_the_responder_rejects_an_unexpected_identity_and_sends_nothing(lab):
    lab.obtain_certificates()
    lab.configure(lab.b, expected_peer_id="client-x")
    results = Results()
    lab.start_responder(results)

    with pytest.raises(ConnectionClosedError):
        lab.a.exchange_with_peer()

    assert isinstance(results.first(), CertificateVerificationError)
    assert lab.a.peer_certificate is None
    assert lab.b.peer_certificate is None


def test_a_forged_certificate_is_rejected_by_the_responder(lab, connect, outsider_key):
    lab.obtain_certificates()
    results = Results()
    responder = lab.start_responder(results)
    rogue_key = outsider_key
    rogue_ca = make_ca_certificate(rogue_key)
    forged = make_client_certificate(rogue_ca, rogue_key, rogue_key, "client-a")
    connection = connect(responder)

    connection.send_message(
        CERTIFICATE_EXCHANGE, {"certificate": b64_encode(certificate_to_der(forged))}
    )

    with pytest.raises(ConnectionClosedError):
        connection.receive_message()
    assert isinstance(results.first(), CertificateVerificationError)
    assert lab.b.peer_certificate is None


MALFORMED_MESSAGES = {
    "wrong-type": ("PING", {}),
    "missing-field": (CERTIFICATE_EXCHANGE, {}),
    "extra-field": (CERTIFICATE_EXCHANGE, {"certificate": "AAAA", "extra": 1}),
    "invalid-base64": (CERTIFICATE_EXCHANGE, {"certificate": "***"}),
    "not-text": (CERTIFICATE_EXCHANGE, {"certificate": 5}),
    "garbage-certificate": (CERTIFICATE_EXCHANGE, {"certificate": b64_encode(b"garbage")}),
}


@pytest.mark.parametrize(
    ("message_type", "payload"), MALFORMED_MESSAGES.values(), ids=MALFORMED_MESSAGES.keys()
)
def test_malformed_messages_end_the_exchange_without_an_answer(lab, connect, message_type, payload):
    lab.obtain_certificates()
    results = Results()
    connection = connect(lab.start_responder(results))

    connection.send_message(message_type, payload)

    with pytest.raises(ConnectionClosedError):
        connection.receive_message()
    assert isinstance(results.first(), CertificateError)


def test_a_dropped_connection_and_a_silent_peer_are_reported_by_the_responder(lab, connect):
    lab.obtain_certificates()
    lab.configure(lab.b, timeout_seconds=SHORT_TIMEOUT_SECONDS)
    dropped, silent = Results(), Results()

    responder = lab.start_responder(dropped)
    connect(responder).close()
    assert isinstance(dropped.first(), ConnectionClosedError)

    responder.shutdown()
    responder = lab.start_responder(silent)
    connect(responder)
    assert isinstance(silent.first(), NetworkTimeoutError)


def reply_function(type_and_payload):
    def handler(connection):
        connection.receive_message()
        if type_and_payload is not None:
            connection.send_message(*type_and_payload)

    return handler


def certificate_reply(certificate):
    return (CERTIFICATE_EXCHANGE, {"certificate": b64_encode(certificate_to_der(certificate))})


BAD_PEER_REPLIES = {
    "no-reply": (lambda context: None, ConnectionClosedError),
    "wrong-type": (lambda context: ("PING", {}), CertificateExchangeError),
    "missing-field": (lambda context: (CERTIFICATE_EXCHANGE, {}), CertificateExchangeError),
    "invalid-base64": (
        lambda context: (CERTIFICATE_EXCHANGE, {"certificate": "***"}),
        CertificateExchangeError,
    ),
    "garbage-certificate": (
        lambda context: (CERTIFICATE_EXCHANGE, {"certificate": b64_encode(b"garbage")}),
        CertificateRequestError,
    ),
    "forged-certificate": (
        lambda context: certificate_reply(context.forged_b),
        CertificateVerificationError,
    ),
    "certificate-of-another-client": (
        lambda context: certificate_reply(context.certificate_a),
        CertificateVerificationError,
    ),
}


@pytest.mark.parametrize(
    ("make_reply", "expected_error"), BAD_PEER_REPLIES.values(), ids=BAD_PEER_REPLIES.keys()
)
def test_the_initiator_rejects_bad_answers_from_the_peer(
    lab, start_server, outsider_key, make_reply, expected_error
):
    lab.obtain_certificates()
    rogue_ca = make_ca_certificate(outsider_key)
    context = SimpleNamespace(
        forged_b=make_client_certificate(rogue_ca, outsider_key, outsider_key, "client-b"),
        certificate_a=lab.a.certificate,
    )
    fake_peer = start_server(reply_function(make_reply(context)))
    lab.configure(lab.a, responder_port=fake_peer.address[1])

    with pytest.raises(expected_error):
        lab.a.exchange_with_peer()
    assert lab.a.peer_certificate is None


def test_the_exchange_needs_a_certificate_first(lab):
    with pytest.raises(CertificateExchangeError):
        lab.a.exchange_with_peer()
    with pytest.raises(CertificateExchangeError):
        lab.b.start_responder()


WRONG_CERTIFICATES = {
    "public-key-of-someone-else": ({"use_other_key": True}, "expected key"),
    "subject-of-another-client": ({"subject_id": "client-b"}, "subject ID"),
    "expired": (
        {"not_before": now() - timedelta(days=60), "not_after": now() - timedelta(days=30)},
        "expired",
    ),
    "marked-as-ca": ({"is_ca": True}, "must not be a CA"),
}


@pytest.mark.parametrize(
    ("changes", "message"), WRONG_CERTIFICATES.values(), ids=WRONG_CERTIFICATES.keys()
)
def test_a_client_rejects_a_certificate_that_is_not_its_own(
    lab, start_server, outsider_key, changes, message
):
    ca_key = outsider_key
    ca_certificate = make_ca_certificate(ca_key)
    changes = dict(changes)
    use_other_key = changes.pop("use_other_key", False)
    subject_id = changes.pop("subject_id", "client-a")

    def fake_ca(connection):
        request = parse_certificate_request(csr_from_request(connection.receive_message()))
        public_key = outsider_key.public_key() if use_other_key else request.public_key
        certificate = make_client_certificate(
            ca_certificate, ca_key, public_key, subject_id, **changes
        )
        connection.send_message(
            CERTIFICATE_RESPONSE, {"certificate": b64_encode(certificate_to_der(certificate))}
        )

    server = start_server(fake_ca)
    lab.trust(ca_certificate, server.address[1])

    with pytest.raises(CertificateVerificationError, match=message):
        lab.a.obtain_certificate()
    assert lab.a.certificate is None


def test_a_restarted_ca_is_not_trusted_automatically(lab, start_ca):
    old_certificate = lab.authority.certificate
    new_server, new_authority = start_ca(enrolled_clients=lab.enrolled)
    new_port = new_server.address[1]

    lab.trust(old_certificate, new_port)
    with pytest.raises(CertificateVerificationError, match="signature"):
        lab.a.obtain_certificate()

    lab.trust(
        new_authority.certificate,
        new_port,
        fingerprint=public_key_fingerprint(old_certificate.public_key()),
    )
    with pytest.raises(CertificateVerificationError, match="expected fingerprint"):
        lab.a.obtain_certificate()
    assert lab.a.certificate is None

    lab.trust(new_authority.certificate, new_port)
    lab.a.obtain_certificate()
    lab.a.certificate.verify_directly_issued_by(new_authority.certificate)


def test_an_unenrolled_client_is_refused_by_the_ca(lab):
    impostor = Client(lab.a.settings)

    with pytest.raises(EnrollmentError):
        impostor.obtain_certificate()
    assert impostor.certificate is None


def test_missing_trust_settings_stop_the_client(lab):
    lab.configure(lab.a, ca_fingerprint=None)
    with pytest.raises(SettingsError):
        lab.a.obtain_certificate()

    lab.configure(lab.a, ca_fingerprint="ab" * 32, ca_certificate_path=lab.tmp_path / "missing.pem")
    with pytest.raises(CertificateVerificationError):
        lab.a.obtain_certificate()


def test_an_unreachable_ca_is_reported(lab):
    lab.ca_server.shutdown()

    with pytest.raises(NetworkError):
        lab.a.obtain_certificate()
    assert lab.a.certificate is None


def test_a_certificate_with_an_invalid_version_is_reported_and_the_responder_goes_on(lab, connect):
    lab.obtain_certificates()
    results = Results()
    responder = lab.start_responder(results)
    der = certificate_to_der(lab.a.certificate)
    marker = b"\xa0\x03\x02\x01\x02"  # the version field "v3"
    bad = der.replace(marker, b"\xa0\x03\x02\x01\x03")
    assert bad != der

    connection = connect(responder)
    connection.send_message(CERTIFICATE_EXCHANGE, {"certificate": b64_encode(bad)})

    with pytest.raises(ConnectionClosedError):
        connection.receive_message()
    assert isinstance(results.first(), CertificateError)  # reported, not an unhandled exception
    good = connect(responder)  # and the responder still answers a valid certificate
    good.send_message(CERTIFICATE_EXCHANGE, {"certificate": b64_encode(der)})
    assert good.receive_message().type == CERTIFICATE_EXCHANGE
