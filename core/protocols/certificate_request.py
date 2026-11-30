"""Messages between a client and the CA: CERTIFICATE_REQUEST, CERTIFICATE_RESPONSE and ERROR.

CERTIFICATE_REQUEST  {"csr": Base64 DER certificate request}
CERTIFICATE_RESPONSE {"certificate": Base64 DER certificate}
ERROR                {"code": "INVALID_REQUEST" or "REFUSED"}, without any detail
"""

from cryptography import x509

from core.certificates.exceptions import CertificateRequestError, EnrollmentError
from core.certificates.serialization import load_certificate_der
from core.networking.connection import Connection
from core.networking.exceptions import MessageFormatError
from core.networking.messages import Message, b64_decode, b64_encode

CERTIFICATE_REQUEST = "CERTIFICATE_REQUEST"
CERTIFICATE_RESPONSE = "CERTIFICATE_RESPONSE"
ERROR = "ERROR"
INVALID_REQUEST = "INVALID_REQUEST"
REFUSED = "REFUSED"


def csr_from_request(message: Message) -> bytes:
    """CA side: return the DER certificate request of a CERTIFICATE_REQUEST message."""
    if message.type != CERTIFICATE_REQUEST or set(message.payload) != {"csr"}:
        raise CertificateRequestError("not a certificate request message")
    try:
        return b64_decode(message.payload["csr"])
    except MessageFormatError:
        raise CertificateRequestError("invalid certificate request encoding") from None


def request_certificate(connection: Connection, csr_der: bytes) -> x509.Certificate:
    """Client side: send a certificate request and return the certificate that the CA sends back.

    The certificate is not verified here. The caller must check it against the trusted CA
    certificate before using it.
    """
    connection.send_message(CERTIFICATE_REQUEST, {"csr": b64_encode(csr_der)})
    reply = connection.receive_message()
    if reply.type == ERROR:
        if reply.payload.get("code") == REFUSED:
            raise EnrollmentError
        raise CertificateRequestError("the CA rejected the request")
    if reply.type != CERTIFICATE_RESPONSE or set(reply.payload) != {"certificate"}:
        raise CertificateRequestError("unexpected reply from the CA")
    try:
        return load_certificate_der(b64_decode(reply.payload["certificate"]))
    except MessageFormatError:
        raise CertificateRequestError("invalid certificate encoding") from None
