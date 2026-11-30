from collections.abc import Callable

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from apps.certificate_authority.settings import SettingsError
from apps.client_common.settings import ClientSettings
from core.certificates.exceptions import CertificateError, CertificateExchangeError
from core.certificates.requests import create_certificate_request
from core.certificates.verification import load_trusted_ca_certificate, verify_client_certificate
from core.crypto.hashing import public_key_fingerprint
from core.crypto.rsa import generate_rsa_private_key
from core.networking.connection import Connection
from core.networking.exceptions import NetworkError
from core.networking.server import Server
from core.protocols.certificate_exchange import initiate_exchange, respond_to_exchange
from core.protocols.certificate_request import request_certificate

RESPONDER_MAX_CONNECTIONS = 2


class Client:
    """The part of Client A and Client B that is the same: key pair, certificate and exchange.

    The private key is created here and only ever held in memory. After a successful exchange
    `peer_certificate` holds the verified certificate of the other client, for the Master Key
    protocol.
    """

    def __init__(self, settings: ClientSettings) -> None:
        self.settings = settings
        self._private_key = generate_rsa_private_key()
        self.ca_certificate: x509.Certificate | None = None
        self.certificate: x509.Certificate | None = None
        self.peer_certificate: x509.Certificate | None = None

    @property
    def fingerprint(self) -> str:
        return public_key_fingerprint(self._private_key.public_key())

    @property
    def peer_public_key(self) -> RSAPublicKey | None:
        return None if self.peer_certificate is None else self.peer_certificate.public_key()

    def obtain_certificate(self) -> x509.Certificate:
        """Ask the CA for a certificate and accept it only after it has been fully verified."""
        settings = self.settings
        if settings.ca_certificate_path is None or settings.ca_fingerprint is None:
            raise SettingsError("set ca_certificate and ca_fingerprint in [trust]")
        ca_certificate = load_trusted_ca_certificate(
            settings.ca_certificate_path, settings.ca_fingerprint
        )
        request = create_certificate_request(self._private_key, settings.subject_id)
        with Connection.connect(
            settings.ca_host, settings.ca_port, settings.timeout_seconds
        ) as connection:
            certificate = request_certificate(connection, request)
        verify_client_certificate(
            certificate, ca_certificate, settings.subject_id, self._private_key.public_key()
        )
        self.ca_certificate = ca_certificate
        self.certificate = certificate
        return certificate

    def exchange_with_peer(self) -> x509.Certificate:
        """Client A: connect to Client B, send the own certificate and verify the one of B."""
        self._require_certificate()
        settings = self.settings
        with Connection.connect(
            settings.responder_host, settings.responder_port, settings.timeout_seconds
        ) as connection:
            peer_certificate = initiate_exchange(
                connection, self.certificate, self.ca_certificate, settings.expected_peer_id
            )
        self.peer_certificate = peer_certificate
        return peer_certificate

    def start_responder(
        self, on_exchange: Callable[[x509.Certificate | Exception], None] | None = None
    ) -> Server:
        """Client B: listen for Client A. `on_exchange` gets the verified certificate or the error.

        The Server closes a connection when its handler returns.
        """
        self._require_certificate()
        settings = self.settings
        certificate, ca_certificate = self.certificate, self.ca_certificate

        def handle(connection: Connection) -> None:
            try:
                peer_certificate = respond_to_exchange(
                    connection, certificate, ca_certificate, settings.expected_peer_id
                )
            except (CertificateError, NetworkError) as error:
                if on_exchange is not None:
                    on_exchange(error)
                return
            self.peer_certificate = peer_certificate
            if on_exchange is not None:
                on_exchange(peer_certificate)

        server = Server(
            settings.responder_host,
            settings.responder_port,
            handle,
            settings.timeout_seconds,
            RESPONDER_MAX_CONNECTIONS,
        )
        server.start()
        return server

    def _require_certificate(self) -> None:
        if self.certificate is None or self.ca_certificate is None:
            raise CertificateExchangeError("obtain a certificate before the exchange")
