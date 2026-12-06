from collections.abc import Callable
from functools import partial

from apps.certificate_authority.settings import CASettings
from core.certificates.authority import CertificateAuthority
from core.certificates.exceptions import CertificateError, EnrollmentError
from core.certificates.serialization import certificate_to_der
from core.networking.connection import Connection
from core.networking.exceptions import NetworkError
from core.networking.messages import b64_encode
from core.networking.server import Server
from core.protocols.certificate_request import (
    CERTIFICATE_RESPONSE,
    ERROR,
    INVALID_REQUEST,
    REFUSED,
    csr_from_request,
)

REQUEST_RECEIVED = "request_received"
ISSUED = "issued"
REJECTED = "rejected"
ERROR_EVENT = "error"
CLOSED = "closed"

Observer = Callable[[str, object], None]


def handle_connection(
    connection: Connection, authority: CertificateAuthority, observer: Observer | None = None
) -> None:
    """Answer one certificate request. The server closes the connection afterwards.

    A refused or invalid request gets a fixed error code, never a reason or an exception text.
    `observer(event, detail)` is told what happens (for a GUI): REQUEST_RECEIVED, ISSUED (the
    certificate), REJECTED (the error code), ERROR_EVENT and CLOSED. It never gets secrets.
    """

    def notify(event: str, detail: object = None) -> None:
        if observer is not None:
            observer(event, detail)

    try:
        message = connection.receive_message()
        notify(REQUEST_RECEIVED)
        try:
            certificate = authority.issue_certificate(csr_from_request(message))
        except EnrollmentError:
            notify(REJECTED, REFUSED)
            connection.send_message(ERROR, {"code": REFUSED})
            return
        except CertificateError:
            notify(REJECTED, INVALID_REQUEST)
            connection.send_message(ERROR, {"code": INVALID_REQUEST})
            return
        notify(ISSUED, certificate)
        der = b64_encode(certificate_to_der(certificate))
        connection.send_message(CERTIFICATE_RESPONSE, {"certificate": der})
    except NetworkError:
        notify(ERROR_EVENT, "the connection failed or sent an invalid message")
        raise
    finally:
        notify(CLOSED)


def create_server(
    settings: CASettings, authority: CertificateAuthority, observer: Observer | None = None
) -> Server:
    return Server(
        settings.host,
        settings.port,
        partial(handle_connection, authority=authority, observer=observer),
        settings.timeout_seconds,
        settings.max_connections,
    )
