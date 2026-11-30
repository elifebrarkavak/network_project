from functools import partial

from apps.certificate_authority.settings import CASettings
from core.certificates.authority import CertificateAuthority
from core.certificates.exceptions import CertificateError, EnrollmentError
from core.certificates.serialization import certificate_to_der
from core.networking.connection import Connection
from core.networking.messages import b64_encode
from core.networking.server import Server
from core.protocols.certificate_request import (
    CERTIFICATE_RESPONSE,
    ERROR,
    INVALID_REQUEST,
    REFUSED,
    csr_from_request,
)


def handle_connection(connection: Connection, authority: CertificateAuthority) -> None:
    """Answer one certificate request. The server closes the connection afterwards.

    A refused or invalid request gets a fixed error code, never a reason or an exception text.
    """
    message = connection.receive_message()
    try:
        certificate = authority.issue_certificate(csr_from_request(message))
    except EnrollmentError:
        connection.send_message(ERROR, {"code": REFUSED})
        return
    except CertificateError:
        connection.send_message(ERROR, {"code": INVALID_REQUEST})
        return
    der = b64_encode(certificate_to_der(certificate))
    connection.send_message(CERTIFICATE_RESPONSE, {"certificate": der})


def create_server(settings: CASettings, authority: CertificateAuthority) -> Server:
    return Server(
        settings.host,
        settings.port,
        partial(handle_connection, authority=authority),
        settings.timeout_seconds,
        settings.max_connections,
    )
