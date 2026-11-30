"""Protocol 1, messages (1) and (2): A sends certificate A to B, then B sends certificate B to A.

CERTIFICATE_EXCHANGE {"certificate": Base64 DER certificate}

Each side verifies the certificate of the other against the trusted CA. B sends its own certificate
only after certificate A is valid. After any failure the connection is closed.
This exchange does not prove that the sender owns the private key of the certificate it sent.
"""

from cryptography import x509

from core.certificates.exceptions import CertificateError, CertificateExchangeError
from core.certificates.serialization import certificate_to_der, load_certificate_der
from core.certificates.verification import verify_client_certificate
from core.networking.connection import Connection
from core.networking.exceptions import MessageFormatError
from core.networking.messages import b64_decode, b64_encode

CERTIFICATE_EXCHANGE = "CERTIFICATE_EXCHANGE"


def _send_certificate(connection: Connection, certificate: x509.Certificate) -> None:
    der = b64_encode(certificate_to_der(certificate))
    connection.send_message(CERTIFICATE_EXCHANGE, {"certificate": der})


def _receive_certificate(connection: Connection) -> x509.Certificate:
    message = connection.receive_message()
    if message.type != CERTIFICATE_EXCHANGE or set(message.payload) != {"certificate"}:
        raise CertificateExchangeError("unexpected message in the certificate exchange")
    try:
        der = b64_decode(message.payload["certificate"])
    except MessageFormatError:
        raise CertificateExchangeError("the certificate is not valid Base64") from None
    return load_certificate_der(der)


def initiate_exchange(
    connection: Connection,
    own_certificate: x509.Certificate,
    ca_certificate: x509.Certificate,
    expected_peer_id: str,
) -> x509.Certificate:
    """Initiator (Client A): send own certificate, then verify and return the certificate of B."""
    _send_certificate(connection, own_certificate)
    try:
        peer_certificate = _receive_certificate(connection)
        verify_client_certificate(peer_certificate, ca_certificate, expected_peer_id)
    except CertificateError:
        connection.close()
        raise
    return peer_certificate


def respond_to_exchange(
    connection: Connection,
    own_certificate: x509.Certificate,
    ca_certificate: x509.Certificate,
    expected_peer_id: str,
) -> x509.Certificate:
    """Responder (Client B): verify the certificate of A, and only then send own certificate."""
    try:
        peer_certificate = _receive_certificate(connection)
        verify_client_certificate(peer_certificate, ca_certificate, expected_peer_id)
    except CertificateError:
        connection.close()
        raise
    _send_certificate(connection, own_certificate)
    return peer_certificate
