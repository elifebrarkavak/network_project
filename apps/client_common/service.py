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
from core.protocols.secure_messaging import Ended, Incoming, SecureChannel
from core.protocols.session_key_exchange import (
    EstablishedKeys,
    initiate_session_key_exchange,
    respond_to_session_key_exchange,
)

RESPONDER_MAX_CONNECTIONS = 2
PROTOCOL_FAILURES = (ProtocolError, CertificateError, CryptoError, NetworkError)

TraceCallback = Callable[[str, str], None]
EventHandler = Callable[[Incoming | Ended], None]


def _report(progress: ProgressCallback | None, text: str) -> None:
    if progress is not None:
        progress(text)


class _TracedConnection:
    """Tells `trace(direction, message_type)` about every message that was sent or received."""

    def __init__(self, connection: Connection, trace: TraceCallback) -> None:
        self._connection = connection
        self._trace = trace

    def send_message(self, message_type: str, payload: dict[str, object] | None = None) -> None:
        self._connection.send_message(message_type, payload)
        self._trace("sent", message_type)

    def receive_message(self, **options):
        message = self._connection.receive_message(**options)
        self._trace("received", message.type)
        return message

    def close(self) -> None:
        self._connection.close()

    @property
    def closed(self) -> bool:
        return self._connection.closed


def _traced(connection: Connection, trace: TraceCallback | None):
    return connection if trace is None else _TracedConnection(connection, trace)


class Client:
    """The part of Client A and Client B that is the same: key pair, certificate and protocols.

    The private key is created here and only ever held in memory. After a successful exchange
    `peer_certificate` holds the verified certificate of the other client. `master_key` and
    `session_key` come from ONE object, the `EstablishedKeys` of the latest connection that got
    its keys, so they never mix two connections. They are cleared when a new handshake starts
    and when the session key protocol of their connection fails. When several connections run at
    once, the results handed to the callbacks belong to their own connections.
    """

    def __init__(self, settings: ClientSettings) -> None:
        self.settings = settings
        self._private_key = generate_rsa_private_key()
        self.ca_certificate: x509.Certificate | None = None
        self.certificate: x509.Certificate | None = None
        self.peer_certificate: x509.Certificate | None = None
        self._keys: EstablishedKeys | None = None
        self._connection: Connection | None = None
        self.trace: TraceCallback | None = None  # a window may watch the messages of a connection

    @property
    def master_key(self) -> bytes | None:
        keys = self._keys
        return None if keys is None else keys.master_key.master_key

    @property
    def session_key(self) -> bytes | None:
        keys = self._keys
        return None if keys is None or keys.session_key is None else keys.session_key.session_key

    @property
    def fingerprint(self) -> str:
        return public_key_fingerprint(self._private_key.public_key())

    @property
    def peer_public_key(self) -> RSAPublicKey | None:
        return None if self.peer_certificate is None else self.peer_certificate.public_key()

    def verify_ca_certificate(self) -> x509.Certificate:
        """Load the trusted CA certificate from its file and check it against the fingerprint.

        The fingerprint is the one that the user got over a trusted channel (never computed from
        the file). Nothing else works before this succeeds.
        """
        settings = self.settings
        if settings.ca_certificate_path is None or settings.ca_fingerprint is None:
            raise SettingsError("set ca_certificate and ca_fingerprint in [trust]")
        self.ca_certificate = None
        self.ca_certificate = load_trusted_ca_certificate(
            settings.ca_certificate_path, settings.ca_fingerprint
        )
        return self.ca_certificate

    def obtain_certificate(self) -> x509.Certificate:
        """Ask the CA for a certificate and accept it only after it has been fully verified."""
        settings = self.settings
        ca_certificate = self.verify_ca_certificate()
        request = create_certificate_request(self._private_key, settings.subject_id)
        with Connection.connect(
            settings.ca_host, settings.ca_port, settings.timeout_seconds
        ) as connection:
            self._connection = connection
            certificate = request_certificate(connection, request)
        verify_client_certificate(
            certificate, ca_certificate, settings.subject_id, self._private_key.public_key()
        )
        self.certificate = certificate
        return certificate

    def cancel(self) -> None:
        """Close the connection that is in use (from another thread). The operation then fails."""
        connection = self._connection
        if connection is not None:
            connection.close()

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
    ) -> EstablishedKeys:
        """Client A: certificate exchange, Master Key and Session Key protocols, one connection.

        The connection is closed afterwards. Each protocol starts only after the one before it
        has finished successfully.
        """
        self._require_certificate()
        self.peer_certificate = self._keys = None
        with Connection.connect(
            self.settings.responder_host,
            self.settings.responder_port,
            self.settings.timeout_seconds,
        ) as connection:
            self._connection = connection
            keys = self._initiate_protocols(_traced(connection, self.trace), on_exchange, progress)
        self._keys = keys
        return keys

    def open_secure_session(
        self,
        on_exchange: Callable[[x509.Certificate], None] | None = None,
        progress: ProgressCallback | None = None,
    ) -> SecureChannel:
        """Client A: the three protocols, then the secure messaging session, on one connection.

        The connection stays open and belongs to the returned channel. Messaging starts only when
        the ready message of B has been verified, which also proves that B accepted the Session
        Key. When the session ends, its keys are dropped; a new session runs all protocols again.
        """
        self._require_certificate()
        self.peer_certificate = self._keys = None
        settings = self.settings
        connection = Connection.connect(
            settings.responder_host, settings.responder_port, settings.timeout_seconds
        )
        self._connection = connection
        try:
            keys = self._initiate_protocols(_traced(connection, self.trace), on_exchange, progress)
            self._keys = keys
            channel = SecureChannel(
                connection,
                keys,
                settings.subject_id,
                settings.expected_peer_id,
                initiator=True,
                on_end=lambda: self._drop_keys(keys),
            )
            _report(progress, "Waiting for the secure session ready message")
            channel.await_ready()
            _report(progress, "Secure session ready message verified")
        except BaseException:
            connection.close()
            self._keys = None
            raise
        return channel

    def _drop_keys(self, keys: EstablishedKeys) -> None:
        if self._keys is keys:  # the keys of another connection are not touched
            self._keys = None

    def _initiate_protocols(
        self,
        connection: Connection,
        on_exchange: Callable[[x509.Certificate], None] | None,
        progress: ProgressCallback | None,
    ) -> EstablishedKeys:
        """Protocols 1, 2 and 3 on an open connection. On success it stays open for the caller."""
        settings = self.settings
        peer_certificate = initiate_exchange(
            connection, self.certificate, self.ca_certificate, settings.expected_peer_id
        )
        self.peer_certificate = peer_certificate
        if on_exchange is not None:
            on_exchange(peer_certificate)
        master_key = initiate_master_key_exchange(
            connection,
            self._private_key,
            self.certificate,
            peer_certificate,
            self.ca_certificate,
            settings.subject_id,
            settings.expected_peer_id,
            progress,
        )
        session_key = initiate_session_key_exchange(
            connection, master_key, settings.subject_id, settings.expected_peer_id, progress
        )
        return EstablishedKeys(master_key, session_key)

    def start_responder(
        self,
        on_exchange: Callable[[x509.Certificate | Exception], None] | None = None,
        on_master_key: Callable[[MasterKeyResult | Exception], None] | None = None,
        progress: ProgressCallback | None = None,
        on_session_key: Callable[[EstablishedKeys | Exception], None] | None = None,
        on_secure_session: Callable[[SecureChannel | Exception], EventHandler | None] | None = None,
    ) -> Server:
        """Client B: listen for Client A.

        `on_exchange` gets the verified certificate or the error of the certificate exchange.
        Only after a verified certificate the Master Key protocol follows on the same connection,
        and `on_master_key` gets its result or its error. Only after an accepted Master Key the
        Session Key protocol follows, and `on_session_key` gets the `EstablishedKeys` of this
        connection or the error. The Server closes a connection when its handler returns.
        """
        self._require_certificate()
        settings = self.settings
        certificate, ca_certificate = self.certificate, self.ca_certificate

        def handle(connection: Connection) -> None:
            self._keys = None  # a new handshake never keeps the keys of an older one
            raw, connection = connection, _traced(connection, self.trace)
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
                master_key = respond_to_master_key_exchange(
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
            keys = self._keys = EstablishedKeys(master_key)
            if on_master_key is not None:
                on_master_key(master_key)
            try:
                session_key = respond_to_session_key_exchange(
                    connection,
                    master_key,
                    settings.subject_id,
                    settings.expected_peer_id,
                    progress,
                )
            except PROTOCOL_FAILURES as error:
                if self._keys is keys:  # the keys of another connection are not touched
                    self._keys = None
                if on_session_key is not None:
                    on_session_key(error)
                return
            keys = self._keys = EstablishedKeys(master_key, session_key)
            if on_session_key is not None:
                on_session_key(keys)
            if on_secure_session is not None:
                self._serve_secure_session(raw, keys, progress, on_secure_session)

        server = Server(
            settings.responder_host,
            settings.responder_port,
            handle,
            settings.timeout_seconds,
            RESPONDER_MAX_CONNECTIONS,
        )
        server.start()
        return server

    def _serve_secure_session(self, connection, keys, progress, on_secure_session) -> None:
        """Client B: send the ready message, then deliver messages until the session ends.

        `on_secure_session` gets the channel (or the error) and returns the function that gets the
        received messages. The connection stays open as long as this runs.
        """
        settings = self.settings
        channel = SecureChannel(
            connection,
            keys,
            settings.subject_id,
            settings.expected_peer_id,
            initiator=False,
            on_end=lambda: self._drop_keys(keys),
        )
        try:
            channel.announce_ready()
        except PROTOCOL_FAILURES as error:
            on_secure_session(error)
            return
        _report(progress, "Secure session ready message sent")
        handler = on_secure_session(channel)
        if handler is None:
            channel.close()
            return
        channel.run(handler)

    def _require_certificate(self) -> None:
        if self.certificate is None or self.ca_certificate is None:
            raise CertificateExchangeError("obtain a certificate before the exchange")
