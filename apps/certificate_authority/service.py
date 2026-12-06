"""The Certificate Authority without any GUI: enrollment, start and stop, counters and events.

A window uses this class and shows its state. The CA key and certificate are created at every
start, so a CA that is started again has a new key. The enrollment can be changed only while the
server is not running (fail closed): the running authority works on a copy that is made at start.
"""

import enum
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509

from apps.certificate_authority.server import (
    CLOSED,
    ERROR_EVENT,
    ISSUED,
    REJECTED,
    REQUEST_RECEIVED,
    create_server,
)
from apps.certificate_authority.settings import CASettings
from core.certificates.authority import CertificateAuthority
from core.certificates.exceptions import CertificateError, EnrollmentTableError
from core.certificates.serialization import certificate_to_pem
from core.certificates.validation import (
    is_valid_subject_id,
    normalize_fingerprint,
    validate_enrollment_table,
)
from core.crypto.hashing import public_key_fingerprint
from core.networking.exceptions import NetworkError
from core.networking.server import Server


class CAState(enum.Enum):
    OFFLINE = "Offline"
    STARTING = "Starting"
    ONLINE = "Online"
    STOPPING = "Stopping"
    ERROR = "Error"


class CAServiceError(Exception):
    """An operation is not allowed now or its input is invalid. The text is shown to the user."""


@dataclass(frozen=True)
class CAEvent:
    """Something that happened. `level` is "info", "success", "warning" or "error"."""

    text: str
    level: str = "info"


@dataclass(frozen=True)
class IssuedRecord:
    subject_id: str
    serial_number: int
    fingerprint: str
    issued_at: datetime
    not_before: datetime
    not_after: datetime

    def status(self, now: datetime | None = None) -> str:
        now = now or datetime.now(UTC)
        if now < self.not_before:
            return "Not yet valid"
        return "Expired" if now > self.not_after else "Valid"


class CAService:
    def __init__(
        self,
        enrolled_clients: Mapping[str, str] | None = None,
        on_event: Callable[[CAEvent], None] | None = None,
    ) -> None:
        self._on_event = on_event
        self._lock = threading.Lock()
        self._enrolled: dict[str, str] = dict(enrolled_clients or {})
        self._state = CAState.OFFLINE
        self._authority: CertificateAuthority | None = None
        self._server: Server | None = None
        self._issued: list[IssuedRecord] = []
        self._rejected = 0
        self.last_error: str | None = None

    # --- what a window shows ---------------------------------------------------------------

    @property
    def state(self) -> CAState:
        return self._state

    @property
    def address(self) -> tuple[str, int] | None:
        server = self._server
        return None if server is None else server.address

    @property
    def enrolled(self) -> dict[str, str]:
        with self._lock:
            return dict(self._enrolled)

    @property
    def issued(self) -> list[IssuedRecord]:
        with self._lock:
            return list(self._issued)

    @property
    def rejected_count(self) -> int:
        return self._rejected

    @property
    def ca_certificate(self) -> x509.Certificate | None:
        authority = self._authority
        return None if authority is None else authority.certificate

    @property
    def ca_fingerprint(self) -> str | None:
        authority = self._authority
        return None if authority is None else authority.fingerprint

    @property
    def can_edit_enrollment(self) -> bool:
        return self._state in (CAState.OFFLINE, CAState.ERROR)

    # --- enrollment ------------------------------------------------------------------------

    def add_client(self, subject_id: str, fingerprint: str) -> None:
        """Enroll a client with the fingerprint that the operator checked over a trusted channel."""
        subject_id = subject_id.strip()
        normalized = normalize_fingerprint(fingerprint)
        if not is_valid_subject_id(subject_id):
            raise CAServiceError(
                "Subject ID must be 1 to 32 letters, digits, '_' or '-' "
                "and start with a letter or digit."
            )
        if normalized is None:
            raise CAServiceError("The fingerprint must be 64 hexadecimal digits (SHA-256).")
        self._require_editable()
        with self._lock:
            if subject_id in self._enrolled:
                raise CAServiceError(f"{subject_id} is already enrolled. Remove it first.")
            try:  # the same policy as the CA itself and the settings file
                validate_enrollment_table({**self._enrolled, subject_id: normalized})
            except EnrollmentTableError as error:
                raise CAServiceError(f"Cannot enroll: {error}.") from None
            self._enrolled[subject_id] = normalized
        self._emit(CAEvent(f"Enrollment approved for {subject_id}", "success"))

    def remove_client(self, subject_id: str) -> None:
        self._require_editable()
        with self._lock:
            if subject_id not in self._enrolled:
                raise CAServiceError(f"{subject_id} is not enrolled.")
            del self._enrolled[subject_id]
        self._emit(CAEvent(f"Enrollment removed for {subject_id}", "warning"))

    def _require_editable(self) -> None:
        if not self.can_edit_enrollment:
            raise CAServiceError(
                "Stop the server before changing the enrollment. "
                "Starting it again creates a new CA key."
            )

    # --- server ----------------------------------------------------------------------------

    def start(self, settings: CASettings) -> tuple[str, int]:
        """Create a new CA key and certificate and start serving. Blocks until it is online."""
        if self._state not in (CAState.OFFLINE, CAState.ERROR):
            raise CAServiceError("The server is already running.")
        self._state = CAState.STARTING
        self.last_error = None
        try:
            with self._lock:
                enrolled = dict(self._enrolled)
                self._issued = []
            self._rejected = 0
            authority = CertificateAuthority(enrolled, settings.client_validity_days)
            server = create_server(settings, authority, self._observe)
            server.start()
        except (NetworkError, CertificateError, OSError, ValueError) as error:
            self._state = CAState.ERROR
            self.last_error = str(error) or "The server could not be started."
            self._emit(CAEvent(f"Error: {self.last_error}", "error"))
            raise CAServiceError(self.last_error) from None
        self._authority, self._server = authority, server
        self._state = CAState.ONLINE
        host, port = server.address
        self._emit(CAEvent(f"Server started on {host}:{port} (new CA key created)", "success"))
        return host, port

    def stop(self) -> None:
        """Stop serving and discard the CA key. Safe to call when the server is not running."""
        server = self._server
        if server is None:
            self._state = CAState.OFFLINE
            return
        self._state = CAState.STOPPING
        server.shutdown()
        self._server = self._authority = None
        self._state = CAState.OFFLINE
        self._emit(CAEvent("Server stopped (CA key discarded)", "warning"))

    def export_ca_certificate(self, path: Path) -> None:
        """Write the PUBLIC CA certificate. The private key is not reachable from here."""
        certificate = self.ca_certificate
        if certificate is None:
            raise CAServiceError("Start the server first: the CA certificate is created at start.")
        try:
            Path(path).write_bytes(certificate_to_pem(certificate))
        except OSError as error:
            raise CAServiceError(f"Cannot write the file: {error.strerror}") from None
        self._emit(CAEvent(f"CA certificate exported to {path}", "info"))

    # --- events of the running server (called from server threads) ---------------------------

    def _observe(self, event: str, detail: object) -> None:
        if event == REQUEST_RECEIVED:
            self._emit(CAEvent("Certificate request received"))
        elif event == ISSUED:
            record = _record_of(detail)
            with self._lock:
                self._issued.append(record)
            self._emit(
                CAEvent(
                    f"Certificate issued to {record.subject_id} (serial {record.serial_number:x})",
                    "success",
                )
            )
        elif event == REJECTED:
            self._rejected += 1
            self._emit(CAEvent(f"Certificate request rejected ({detail})", "error"))
        elif event == ERROR_EVENT:
            self._emit(CAEvent(f"Error: {detail}", "error"))
        elif event == CLOSED:
            self._emit(CAEvent("Connection closed"))

    def _emit(self, event: CAEvent) -> None:
        if self._on_event is not None:
            self._on_event(event)


def _record_of(certificate: x509.Certificate) -> IssuedRecord:
    subject = certificate.subject.rfc4514_string().removeprefix("CN=")
    return IssuedRecord(
        subject_id=subject,
        serial_number=certificate.serial_number,
        fingerprint=public_key_fingerprint(certificate.public_key()),
        issued_at=datetime.now(UTC),
        not_before=certificate.not_valid_before_utc,
        not_after=certificate.not_valid_after_utc,
    )
