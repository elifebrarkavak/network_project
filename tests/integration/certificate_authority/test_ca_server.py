import socket
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from cryptography.x509.oid import NameOID

from core.certificates.authority import CertificateAuthority
from core.certificates.exceptions import CertificateRequestError, EnrollmentError
from core.certificates.requests import create_certificate_request
from core.certificates.serialization import certificate_to_der
from core.networking.exceptions import ConnectionClosedError, NetworkError
from core.networking.framing import encode_frame
from core.networking.messages import b64_encode
from core.protocols.certificate_request import (
    CERTIFICATE_REQUEST,
    CERTIFICATE_RESPONSE,
    ERROR,
    INVALID_REQUEST,
    REFUSED,
    request_certificate,
)

WAIT_SECONDS = 5.0
MAX_SHUTDOWN_SECONDS = 2.0
OVERSIZED_REQUEST_BYTES = 10_000


def obtain(connect, server, key, subject_id):
    connection = connect(server)
    return request_certificate(connection, create_certificate_request(key, subject_id))


def subject_of(certificate):
    return certificate.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def test_client_obtains_a_certificate_over_tcp(start_ca, connect, client_a_key):
    server, authority = start_ca()

    certificate = obtain(connect, server, client_a_key, "client-a")

    certificate.verify_directly_issued_by(authority.certificate)
    assert subject_of(certificate) == "client-a"
    assert certificate.public_key().public_numbers() == client_a_key.public_key().public_numbers()


def test_client_a_and_client_b_get_separate_certificates(
    start_ca, connect, client_a_key, client_b_key
):
    server, authority = start_ca()

    certificate_a = obtain(connect, server, client_a_key, "client-a")
    certificate_b = obtain(connect, server, client_b_key, "client-b")

    assert (subject_of(certificate_a), subject_of(certificate_b)) == ("client-a", "client-b")
    assert certificate_a.serial_number != certificate_b.serial_number
    for certificate in (certificate_a, certificate_b):
        certificate.verify_directly_issued_by(authority.certificate)


def test_simultaneous_requests_are_all_served(start_ca, connect, client_a_key, client_b_key):
    server, authority = start_ca()
    jobs = [(client_a_key, "client-a"), (client_b_key, "client-b")] * 4

    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        certificates = list(pool.map(lambda job: obtain(connect, server, *job), jobs))

    assert len({certificate.serial_number for certificate in certificates}) == len(jobs)
    for certificate, (_, subject_id) in zip(certificates, jobs, strict=True):
        assert subject_of(certificate) == subject_id
        certificate.verify_directly_issued_by(authority.certificate)


def test_refused_requests_raise_an_enrollment_error(start_ca, connect, client_a_key, outsider_key):
    server, _ = start_ca()
    attempts = [
        (outsider_key, "client-a"),
        (outsider_key, "mallory"),
        (client_a_key, "client-b"),
    ]

    for key, subject_id in attempts:
        with pytest.raises(EnrollmentError):
            obtain(connect, server, key, subject_id)


def test_the_error_message_contains_only_a_code_and_the_connection_closes(
    start_ca, connect, outsider_key
):
    server, _ = start_ca()
    connection = connect(server)
    request = create_certificate_request(outsider_key, "client-a")

    connection.send_message(CERTIFICATE_REQUEST, {"csr": b64_encode(request)})
    reply = connection.receive_message()

    assert (reply.type, reply.payload) == (ERROR, {"code": REFUSED})
    with pytest.raises(ConnectionClosedError):
        connection.receive_message()


def test_an_invalid_request_gets_a_generic_error(start_ca, connect, client_a_key):
    server, _ = start_ca()

    with pytest.raises(CertificateRequestError):
        request_certificate(connect(server), b"garbage")
    connection = connect(server)
    connection.send_message(CERTIFICATE_REQUEST, {"csr": b64_encode(b"garbage")})

    assert connection.receive_message().payload == {"code": INVALID_REQUEST}


INVALID_MESSAGES = {
    "wrong-type": ("PING", {}),
    "no-csr": (CERTIFICATE_REQUEST, {}),
    "extra-field": (CERTIFICATE_REQUEST, {"csr": b64_encode(b"x"), "extra": 1}),
    "csr-not-text": (CERTIFICATE_REQUEST, {"csr": 5}),
    "csr-not-base64": (CERTIFICATE_REQUEST, {"csr": "***"}),
    "csr-not-a-request": (CERTIFICATE_REQUEST, {"csr": b64_encode(b"garbage")}),
    "csr-too-large": (CERTIFICATE_REQUEST, {"csr": b64_encode(bytes(OVERSIZED_REQUEST_BYTES))}),
}


@pytest.mark.parametrize(
    ("message_type", "payload"), INVALID_MESSAGES.values(), ids=INVALID_MESSAGES.keys()
)
def test_invalid_messages_get_an_error_reply(start_ca, connect, message_type, payload):
    server, _ = start_ca()
    connection = connect(server)

    connection.send_message(message_type, payload)
    reply = connection.receive_message()

    assert (reply.type, reply.payload) == (ERROR, {"code": INVALID_REQUEST})


MALFORMED_FRAMES = {
    "oversized-length": b"\xff\xff\xff\xff",
    "zero-length": b"\x00\x00\x00\x00",
    "partial-header": b"\x00\x00",
    "not-json": encode_frame(b"not json"),
}


@pytest.mark.parametrize("data", MALFORMED_FRAMES.values(), ids=MALFORMED_FRAMES.keys())
def test_malformed_frames_close_the_connection_and_the_ca_keeps_working(
    start_ca, connect, client_a_key, data
):
    server, authority = start_ca()
    with socket.create_connection(server.address, timeout=WAIT_SECONDS) as raw:
        raw.sendall(data)
        raw.shutdown(socket.SHUT_WR)
        try:
            closed_by_ca = raw.recv(1) == b""
        except ConnectionResetError:
            closed_by_ca = True

    assert closed_by_ca
    obtain(connect, server, client_a_key, "client-a").verify_directly_issued_by(
        authority.certificate
    )


def test_one_request_is_served_per_connection(start_ca, connect, client_a_key):
    server, _ = start_ca()
    connection = connect(server)

    request_certificate(connection, create_certificate_request(client_a_key, "client-a"))

    with pytest.raises(ConnectionClosedError):
        connection.receive_message()


def test_shutdown_closes_idle_clients_and_stops_listening(start_ca, connect):
    server, _ = start_ca()
    idle_client = connect(server)

    started_at = time.monotonic()
    server.shutdown()

    assert time.monotonic() - started_at < MAX_SHUTDOWN_SECONDS
    with pytest.raises(ConnectionClosedError):
        idle_client.receive_message()
    with pytest.raises(NetworkError):
        connect(server)


def test_client_rejects_a_valid_certificate_with_extra_fields(
    start_server, connect, client_a_key, enrolled_clients
):
    authority = CertificateAuthority(enrolled_clients)
    request = create_certificate_request(client_a_key, "client-a")
    der = b64_encode(certificate_to_der(authority.issue_certificate(request)))

    def fake_ca(connection):
        connection.receive_message()
        connection.send_message(CERTIFICATE_RESPONSE, {"certificate": der, "extra": 1})

    with pytest.raises(CertificateRequestError):
        request_certificate(connect(start_server(fake_ca)), request)


BAD_CA_REPLIES = {
    "unknown-error-code": (ERROR, {"code": "OTHER"}, CertificateRequestError),
    "refused": (ERROR, {"code": REFUSED}, EnrollmentError),
    "unexpected-type": ("PONG", {}, CertificateRequestError),
    "extra-field": (CERTIFICATE_RESPONSE, {"certificate": "AAAA", "x": 1}, CertificateRequestError),
    "not-base64": (CERTIFICATE_RESPONSE, {"certificate": "***"}, CertificateRequestError),
    "not-text": (CERTIFICATE_RESPONSE, {"certificate": 5}, CertificateRequestError),
    "not-a-certificate": (
        CERTIFICATE_RESPONSE,
        {"certificate": b64_encode(b"garbage")},
        CertificateRequestError,
    ),
}


@pytest.mark.parametrize(
    ("reply_type", "reply_payload", "expected_error"),
    BAD_CA_REPLIES.values(),
    ids=BAD_CA_REPLIES.keys(),
)
def test_client_rejects_bad_replies_from_a_ca(
    start_server, connect, client_a_key, reply_type, reply_payload, expected_error
):
    def fake_ca(connection):
        connection.receive_message()
        connection.send_message(reply_type, reply_payload)

    connection = connect(start_server(fake_ca))

    with pytest.raises(expected_error):
        request_certificate(connection, create_certificate_request(client_a_key, "client-a"))
