from collections.abc import Callable

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey

from apps.certificate_authority.settings import SettingsError
from apps.client_common.settings import ClientSettings
from core.certificates.exceptions import CertificateError, CertificateExchangeError
from core.certificates.requests import create_certificate_request
from core.certificates.verification import load_trusted_ca_certificate, verify_client_certificate
from core.crypto.exceptions import CryptoError
from core.crypto.hashing import public_key_fingerprint
from core.crypto.rsa import generate_rsa_private_key
from core.networking.connection import Connection
from core.networking.exceptions import NetworkError
from core.networking.server import Server
from core.protocols.certificate_exchange import initiate_exchange, respond_to_exchange
from core.protocols.certificate_request import request_certificate
from core.protocols.exceptions import ProtocolError
from core.protocols.master_key_exchange import (
    MasterKeyResult,
    ProgressCallback,
    initiate_master_key_exchange,
    respond_to_master_key_exchange,
)

RESPONDER_MAX_CONNECTIONS = 2
PROTOCOL_FAILURES = (ProtocolError, CertificateError, CryptoError, NetworkError)


class Client:
    """The part of Client A and Client B that is the same: key pair, certificate and protocols.

    The private key is created here and only ever held in memory. After a successful exchange
    `peer_certificate` holds the verified certificate of the other client. `master_key` is the Km
    of the latest handshake that finished on this side (A: sent, B: accepted). It is cleared when
    a new handshake starts, so a failed handshake never leaves an older key behind. When several
    connections run at once, the result handed to `on_master_key` belongs to its own connection.
    """

    def __init__(self, settings: ClientSettings) -> None:
        self.settings = settings
        self._private_key = generate_rsa_private_key()
        self.ca_certificate: x509.Certificate | None = None
        self.certificate: x509.Certificate | None = None
        self.peer_certificate: x509.Certificate | None = None
        self.master_key: bytes | None = None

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

    def establish_with_peer(
        self,
        on_exchange: Callable[[x509.Certificate], None] | None = None,
        progress: ProgressCallback | None = None,
    ) -> MasterKeyResult:
        """Client A: certificate exchange, then the Master Key protocol on the same connection.

        The connection is closed afterwards (Stage 6 ends here). Nothing is accepted before the
        certificate of B is verified.
        """
        self._require_certificate()
        self.peer_certificate = self.master_key = None
        settings = self.settings
        with Connection.connect(
            settings.responder_host, settings.responder_port, settings.timeout_seconds
        ) as connection:
            peer_certificate = initiate_exchange(
                connection, self.certificate, self.ca_certificate, settings.expected_peer_id
            )
            self.peer_certificate = peer_certificate
            if on_exchange is not None:
                on_exchange(peer_certificate)
            result = initiate_master_key_exchange(
                connection,
                self._private_key,
                self.certificate,
                peer_certificate,
                self.ca_certificate,
                settings.subject_id,
                settings.expected_peer_id,
                progress,
            )
        self.master_key = result.master_key
        return result

    def start_responder(
        self,
        on_exchange: Callable[[x509.Certificate | Exception], None] | None = None,
        on_master_key: Callable[[MasterKeyResult | Exception], None] | None = None,
        progress: ProgressCallback | None = None,
    ) -> Server:
        """Client B: listen for Client A.

        `on_exchange` gets the verified certificate or the error of the certificate exchange.
        Only after a verified certificate the Master Key protocol follows on the same connection,
        and `on_master_key` gets its result or its error. The Server closes a connection when its
        handler returns.
        """
        self._require_certificate()
        settings = self.settings
        certificate, ca_certificate = self.certificate, self.ca_certificate

        def handle(connection: Connection) -> None:
            self.master_key = None  # a new handshake never keeps the key of an older one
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
            try:
                result = respond_to_master_key_exchange(
                    connection,
                    self._private_key,
                    certificate,
                    peer_certificate,
                    ca_certificate,
                    settings.subject_id,
                    settings.expected_peer_id,
                    progress,
                )
            except PROTOCOL_FAILURES as error:
                if on_master_key is not None:
                    on_master_key(error)
                return
            self.master_key = result.master_key
            if on_master_key is not None:
                on_master_key(result)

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
