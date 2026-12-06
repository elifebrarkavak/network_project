"""The window of Client A (initiator) and Client B (responder).

Both roles share this window. What differs (connect or listen) follows the backend: Client A calls
`Client.establish_with_peer`, Client B calls `Client.start_responder`. The window only collects
input, calls the backend in worker threads and shows what the backend reports. Keys, nonces and
secrets are never shown.
"""

import ipaddress
import sys
from pathlib import Path

from PySide6.QtCore import Qt, Signal, Slot
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from apps.certificate_authority.settings import MAX_PORT, SettingsError
from apps.client_common.events import (
    CONNECTION_STAGES,
    Stage,
    StageStatus,
    Update,
    certificate_verified_update,
    failure_update,
    progress_update,
    trace_update,
)
from apps.client_common.service import Client
from apps.client_common.settings import (
    DEFAULT_IDS,
    ROLE_A,
    ROLE_B,
    ClientSettings,
    load_client_settings,
)
from core.certificates.validation import is_valid_subject_id, normalize_fingerprint
from core.networking.exceptions import ConnectionClosedError
from core.networking.server import Server
from core.protocols.secure_messaging import (
    KIND_REJECTED,
    Incoming,
    InvalidMessageText,
    SecureChannel,
    validate_text,
)
from ui.client.messaging_panel import MessagingPanel
from ui.common import theme
from ui.common.widgets import (
    ActivityLog,
    Badge,
    Card,
    InfoGrid,
    Notice,
    StageList,
    certificate_fields,
    copy_to_clipboard,
    make_button,
    muted_label,
    row_of,
)
from ui.common.workers import TaskGroup

ROLE_TITLES = {ROLE_A: "Client A — Initiator", ROLE_B: "Client B — Responder"}
CERTIFICATE_ROWS = [
    "Subject ID",
    "Issuer",
    "Serial number",
    "Public key algorithm",
    "Fingerprint (SHA-256)",
    "Valid from",
    "Valid until",
    "Verification status",
]
CRYPTO_ROWS = {
    "Key pair": "RSA-2048 (public exponent 65537)",
    "Encryption": "RSA-OAEP (SHA-256)",
    "Signatures": "RSA-PSS (SHA-256)",
    "Symmetric cipher": "AES-256-GCM",
    "Hash": "SHA-256",
    "Certificates": "X.509",
    "Master Key length": "256-bit",
    "Session Key length": "256-bit",
}
CANCELLED_TEXT = "Cancelled by the user"


def host_problem(host: str, *, connecting: bool) -> str | None:
    """Why a host address cannot be used, or None. 0.0.0.0 is only for listening."""
    host = host.strip()
    if not host:
        return "Enter a host address."
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None  # a host name
    if connecting and address.is_unspecified:
        return "0.0.0.0 is a listening address. Enter the address of the computer to connect to."
    return None


def _scroll(widget: QWidget) -> QScrollArea:
    area = QScrollArea()
    area.setWidgetResizable(True)
    area.setFrameShape(QScrollArea.Shape.NoFrame)
    area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    area.setWidget(widget)
    return area


def _column(*widgets: QWidget) -> QWidget:
    column = QWidget()
    column.setObjectName("page")
    layout = QVBoxLayout(column)
    layout.setContentsMargins(0, 0, 8, 0)
    layout.setSpacing(14)
    for widget in widgets:
        layout.addWidget(widget)
    layout.addStretch()
    return column


def _form(rows: list[tuple[str, QWidget | QHBoxLayout]]) -> QGridLayout:
    grid = QGridLayout()
    grid.setHorizontalSpacing(12)
    grid.setVerticalSpacing(8)
    grid.setColumnStretch(1, 1)
    for row, (name, field) in enumerate(rows):
        label = QLabel(name)
        label.setProperty("role", "fieldName")
        grid.addWidget(label, row, 0)
        if isinstance(field, QHBoxLayout):
            grid.addLayout(field, row, 1)
        else:
            grid.addWidget(field, row, 1)
    return grid


def _port_spin(value: int) -> QSpinBox:
    spin = QSpinBox()
    spin.setRange(1, MAX_PORT)
    spin.setValue(max(1, value))
    return spin


class ClientWindow(QMainWindow):
    update_received = Signal(object)  # an events.Update, possibly from a backend thread
    secure_session_ready = Signal(object)  # a new SecureChannel of Client B (backend thread)
    channel_event = Signal(object)  # (channel, Incoming or Ended) from a reader thread

    def __init__(
        self, role: str, settings: ClientSettings | None = None, notice: str | None = None
    ) -> None:
        super().__init__()
        self._role = role
        self._settings = settings or ClientSettings(role, *DEFAULT_IDS[role])
        self._client: Client | None = None
        self._server: Server | None = None
        self._ca_trusted = False
        self._connecting = False
        self._cancelling = False
        self._active_stage: Stage | None = None
        self._tasks = TaskGroup(self)
        self._sessions = TaskGroup(
            self
        )  # readers of secure sessions: they run as long as a session
        self._channel: SecureChannel | None = None
        self._sending = False
        self.setWindowTitle(f"{ROLE_TITLES[role]} — Network Security Project")
        self.resize(1300, 900)
        self.setMinimumSize(1000, 700)
        self._build()
        self.update_received.connect(self._apply)
        self.secure_session_ready.connect(self._attach_channel)
        self.channel_event.connect(self._on_channel_event)
        self._sessions.changed.connect(self._refresh)
        self._tasks.changed.connect(self._refresh)
        if notice:
            self.log.add(notice, "warning")
        self._refresh()

    # --- construction ------------------------------------------------------------------------

    def _build(self) -> None:
        central = QWidget()
        central.setObjectName("page")
        layout = QVBoxLayout(central)
        layout.setContentsMargins(24, 20, 24, 16)
        layout.setSpacing(8)
        header = QHBoxLayout()
        title = QLabel(ROLE_TITLES[self._role])
        title.setObjectName("pageTitle")
        self.role_badge = Badge("Initiator" if self._role == ROLE_A else "Responder", "info")
        header.addWidget(title)
        header.addWidget(self.role_badge)
        header.addStretch()
        layout.addLayout(header)
        layout.addWidget(
            muted_label(
                "Certificate request and exchange, Master Key, Session Key and secure messaging."
            )
        )
        self.log = ActivityLog()
        first = _column(self._identity_card(), self._trust_card())
        second = _column(self._peer_card(), self._progress_card())
        third = _column(self._certificates_card(), self._crypto_card())
        columns = QSplitter(Qt.Orientation.Horizontal)
        for index, column in enumerate((first, second, third)):
            columns.addWidget(_scroll(column))
            columns.setStretchFactor(index, 4 if index < 2 else 5)
            columns.setCollapsible(index, False)
        self.messaging = MessagingPanel()
        self.messaging.send_requested.connect(self._send_message)
        self.messaging.disconnect_requested.connect(self._disconnect)
        self.tabs = QTabWidget()
        self.tabs.tabBar().setDrawBase(False)
        self.tabs.addTab(columns, "Session Setup")
        self.tabs.addTab(self.messaging, "Secure Messaging")
        log_card = Card("Protocol Activity Log")
        log_card.body.addWidget(self.log, 1)
        log_card.setMinimumHeight(130)
        rows = QSplitter(Qt.Orientation.Vertical)
        rows.addWidget(self.tabs)
        rows.addWidget(log_card)
        rows.setStretchFactor(0, 5)
        rows.setStretchFactor(1, 2)
        layout.addWidget(rows, 1)
        self.setCentralWidget(central)

    def _identity_card(self) -> Card:
        card = Card("Identity", "The key pair is created once and kept in memory only.")
        self.role_label = QLabel(ROLE_TITLES[self._role])
        self.subject_edit = QLineEdit(self._settings.subject_id)
        self.generate_button = make_button("Generate Keys", "primary")
        self.fingerprint_edit = QLineEdit()
        self.fingerprint_edit.setReadOnly(True)
        self.fingerprint_edit.setProperty("mono", True)
        self.fingerprint_edit.setPlaceholderText("Generate keys to see the fingerprint")
        self.copy_button = make_button("Copy fingerprint")
        self.generate_button.clicked.connect(self._generate_keys)
        self.copy_button.clicked.connect(self._copy_fingerprint)
        card.body.addLayout(
            _form(
                [
                    ("Client role", self.role_label),
                    ("Subject ID", self.subject_edit),
                    ("Public key fingerprint", self.fingerprint_edit),
                ]
            )
        )
        card.body.addLayout(row_of(self.generate_button, self.copy_button))
        self.identity_notice = Notice()
        card.body.addWidget(self.identity_notice)
        return card

    def _trust_card(self) -> Card:
        card = Card(
            "CA Connection and Trust",
            "Enter the CA fingerprint you received over a trusted channel. "
            "It is never read from the file.",
        )
        self.ca_host_edit = QLineEdit(self._settings.ca_host)
        self.ca_port_spin = _port_spin(self._settings.ca_port)
        self.ca_file_edit = QLineEdit(str(self._settings.ca_certificate_path or ""))
        self.ca_file_edit.setPlaceholderText("Trusted CA certificate (.pem)")
        self.browse_button = make_button("Browse…")
        self.browse_button.clicked.connect(self._browse_ca_file)
        self.ca_fingerprint_edit = QLineEdit(self._settings.ca_fingerprint or "")
        self.ca_fingerprint_edit.setProperty("mono", True)
        self.ca_fingerprint_edit.setPlaceholderText("Expected CA fingerprint (64 hex digits)")
        self.verify_button = make_button("Verify CA Certificate")
        self.request_button = make_button("Request Certificate", "primary")
        self.trust_badge = Badge("Not verified", "muted")
        self.verify_button.clicked.connect(self._verify_ca)
        self.request_button.clicked.connect(self._request_certificate)
        self.ca_file_edit.textChanged.connect(self._invalidate_trust)
        self.ca_fingerprint_edit.textChanged.connect(self._invalidate_trust)
        self.ca_port_spin.setFixedWidth(88)
        file_row = row_of(self.ca_file_edit, self.browse_button, stretch=False)
        card.body.addLayout(
            _form(
                [
                    ("CA address", row_of(self.ca_host_edit, self.ca_port_spin, stretch=False)),
                    ("CA certificate", file_row),
                    ("Expected CA fingerprint", self.ca_fingerprint_edit),
                ]
            )
        )
        card.body.addLayout(row_of(self.verify_button, self.request_button, self.trust_badge))
        self.trust_notice = Notice()
        card.body.addWidget(self.trust_notice)
        return card

    def _peer_card(self) -> Card:
        is_a = self._role == ROLE_A
        card = Card(
            "Peer Connection",
            "Client A connects to Client B. Client B listens for Client A.",
        )
        self.peer_host_edit = QLineEdit(self._settings.responder_host)
        self.peer_port_spin = _port_spin(self._settings.responder_port)
        self.peer_id_edit = QLineEdit(self._settings.expected_peer_id)
        self.peer_port_spin.setFixedWidth(88)
        address_name = "Peer address" if is_a else "Listener address"
        card.body.addLayout(
            _form(
                [
                    (address_name, row_of(self.peer_host_edit, self.peer_port_spin, stretch=False)),
                    ("Expected peer ID", self.peer_id_edit),
                ]
            )
        )
        if is_a:
            self.establish_button = make_button("Establish Secure Session", "primary")
            self.cancel_button = make_button("Cancel")
            self.establish_button.clicked.connect(self._establish)
            self.cancel_button.clicked.connect(self._cancel)
            card.body.addLayout(row_of(self.establish_button, self.cancel_button))
        else:
            self.listener_badge = Badge("Not listening", "muted")
            self.listen_button = make_button("Start Listening", "primary")
            self.stop_listen_button = make_button("Stop Listening", "danger")
            self.listen_button.clicked.connect(self._start_listening)
            self.stop_listen_button.clicked.connect(self._stop_listening)
            card.body.addLayout(
                row_of(self.listen_button, self.stop_listen_button, self.listener_badge)
            )
            card.body.addWidget(
                muted_label(
                    "Use 127.0.0.1 for a test on this computer, or 0.0.0.0 to accept connections "
                    "on every network interface. Client A needs the real address of this computer."
                )
            )
        self.peer_notice = Notice()
        card.body.addWidget(self.peer_notice)
        return card

    def _progress_card(self) -> Card:
        card = Card("Protocol Progress")
        self.stages = StageList([(stage, stage.value) for stage in Stage])
        card.body.addWidget(self.stages)
        return card

    def _certificates_card(self) -> Card:
        card = Card("Certificate Information")
        self.own_certificate_info = InfoGrid(CERTIFICATE_ROWS, mono=("Fingerprint (SHA-256)",))
        self.peer_certificate_info = InfoGrid(CERTIFICATE_ROWS, mono=("Fingerprint (SHA-256)",))
        tabs = QTabWidget()
        tabs.addTab(self.own_certificate_info, "My certificate")
        tabs.addTab(self.peer_certificate_info, "Peer certificate")
        self.certificate_tabs = tabs
        card.body.addWidget(tabs)
        return card

    def _crypto_card(self) -> Card:
        card = Card(
            "Cryptographic Information", "Algorithms in use. No key or nonce is ever shown."
        )
        grid = InfoGrid(list(CRYPTO_ROWS))
        grid.set_values(CRYPTO_ROWS)
        card.body.addWidget(grid)
        return card

    # --- helpers -----------------------------------------------------------------------------

    def _current_settings(self) -> ClientSettings:
        """The settings that the fields show now (the fields are checked before this is used)."""
        ca_file = self.ca_file_edit.text().strip()
        return ClientSettings(
            role=self._role,
            subject_id=self.subject_edit.text().strip(),
            expected_peer_id=self.peer_id_edit.text().strip(),
            ca_host=self.ca_host_edit.text().strip(),
            ca_port=self.ca_port_spin.value(),
            responder_host=self.peer_host_edit.text().strip(),
            responder_port=self.peer_port_spin.value(),
            timeout_seconds=self._settings.timeout_seconds,
            ca_certificate_path=Path(ca_file) if ca_file else None,
            ca_fingerprint=normalize_fingerprint(self.ca_fingerprint_edit.text()),
        )

    def _use_settings(self) -> ClientSettings:
        settings = self._current_settings()
        if self._client is not None:
            self._client.settings = settings
        return settings

    def _fail_text(self, error: Exception) -> str:
        if self._cancelling and isinstance(error, ConnectionClosedError):
            return CANCELLED_TEXT
        return str(error) or "The operation failed."

    def _reset_session_state(self) -> None:
        """Forget the certificate, the CA trust and every session state (after a new key)."""
        self._ca_trusted = False
        self.trust_badge.set_status("Not verified", "muted")
        self.stages.reset([Stage.CA_TRUST, Stage.CERTIFICATE_REQUEST, *CONNECTION_STAGES])
        self.own_certificate_info.set_values(None)
        self.peer_certificate_info.set_values(None)
        for notice in (self.trust_notice, self.peer_notice):
            notice.clear_message()

    # --- identity ----------------------------------------------------------------------------

    def _generate_keys(self) -> None:
        subject = self.subject_edit.text().strip()
        if not is_valid_subject_id(subject):
            self.identity_notice.show_message(
                "Subject ID must be 1 to 32 letters, digits, '_' or '-' and start with a "
                "letter or digit.",
                "error",
            )
            return
        if self._client is not None:
            answer = QMessageBox.question(
                self,
                "Generate new keys?",
                "A new key pair makes the current certificate, the peer certificate and the "
                "session state invalid. You must verify the CA and request a certificate again. "
                "Continue?",
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        self.identity_notice.clear_message()
        self._reset_session_state()
        self._client = None
        self.fingerprint_edit.clear()
        self.stages.set_stage(Stage.KEY_GENERATION, StageStatus.IN_PROGRESS.value, "Generating…")
        self.log.add("RSA key generation started")
        settings = self._current_settings()
        self._tasks.run(
            lambda: Client(settings), on_success=self._keys_ready, on_failure=self._keys_failed
        )

    def _keys_ready(self, client: Client) -> None:
        client.trace = self._on_trace
        self._client = client
        self.fingerprint_edit.setText(client.fingerprint)
        self.fingerprint_edit.setCursorPosition(0)
        self.fingerprint_edit.setToolTip(client.fingerprint)
        self.generate_button.setText("Regenerate Keys")
        self.stages.set_stage(
            Stage.KEY_GENERATION, StageStatus.COMPLETED.value, "RSA-2048 key pair in memory"
        )
        self.log.add("RSA key generation completed (the private key stays in memory)", "success")
        self.identity_notice.show_message(
            "Give this fingerprint to the CA operator over a trusted channel.", "info"
        )
        self._refresh()

    def _keys_failed(self, error: Exception) -> None:
        self.stages.set_stage(Stage.KEY_GENERATION, StageStatus.FAILED.value, str(error))
        self.log.add(f"RSA key generation failed: {error}", "error")
        self.identity_notice.show_message(f"Key generation failed: {error}", "error")

    def _copy_fingerprint(self) -> None:
        if self._client is not None:
            copy_to_clipboard(self._client.fingerprint)
            self.identity_notice.show_message("Fingerprint copied to the clipboard.", "success")

    # --- CA trust and certificate ------------------------------------------------------------

    def _browse_ca_file(self) -> None:
        name, _ = QFileDialog.getOpenFileName(
            self, "Trusted CA certificate", "", "PEM certificate (*.pem *.crt);;All files (*)"
        )
        if name:  # the fingerprint is NOT taken from the file: the user must enter it
            self.ca_file_edit.setText(name)
            self.ca_file_edit.setCursorPosition(0)

    def _invalidate_trust(self) -> None:
        """New input means that the CA is not verified any more (the old result is dropped)."""
        if self._ca_trusted or self.trust_badge.text() != "Not verified":
            self._ca_trusted = False
            self.trust_badge.set_status("Not verified", "muted")
            self.stages.set_stage(Stage.CA_TRUST, StageStatus.PENDING.value, "")
            self._refresh()

    def _trust_input_problem(self) -> str | None:
        if not self.ca_file_edit.text().strip():
            return "Select the trusted CA certificate file."
        if normalize_fingerprint(self.ca_fingerprint_edit.text()) is None:
            return "Enter the expected CA fingerprint: 64 hexadecimal digits."
        return None

    def _verify_ca(self) -> None:
        client = self._client
        problem = "Generate keys first." if client is None else self._trust_input_problem()
        if problem:
            self.trust_notice.show_message(problem, "error")
            return
        self.trust_notice.clear_message()
        client.settings = self._use_settings()
        self.stages.set_stage(Stage.CA_TRUST, StageStatus.IN_PROGRESS.value, "Checking…")
        self.log.add("CA trust verification started")
        self._tasks.run(
            client.verify_ca_certificate, on_success=self._ca_verified, on_failure=self._ca_failed
        )

    def _ca_verified(self, _certificate: object) -> None:
        self._ca_trusted = True
        self.trust_badge.set_status("Verified", "success")
        self.stages.set_stage(
            Stage.CA_TRUST, StageStatus.COMPLETED.value, "Matches the fingerprint you entered"
        )
        self.log.add(
            "CA trust verified: the certificate matches the trusted fingerprint", "success"
        )
        self.trust_notice.show_message("The CA certificate is trusted.", "success")
        self._refresh()

    def _ca_failed(self, error: Exception) -> None:
        self._ca_trusted = False
        self.trust_badge.set_status("Verification failed", "error")
        self.stages.set_stage(Stage.CA_TRUST, StageStatus.FAILED.value, str(error))
        self.log.add(f"CA trust verification failed: {error}", "error")
        self.trust_notice.show_message(f"CA verification failed: {error}", "error")
        self._refresh()

    def _request_certificate(self) -> None:
        client = self._client
        if client is None or not self._ca_trusted:
            self.trust_notice.show_message("Verify the CA certificate first.", "error")
            return
        problem = host_problem(self.ca_host_edit.text(), connecting=True)
        if not is_valid_subject_id(self.subject_edit.text().strip()):
            problem = "Enter a valid Subject ID."
        if problem:
            self.trust_notice.show_message(problem, "error")
            return
        self.trust_notice.clear_message()
        client.settings = self._use_settings()
        self.stages.set_stage(Stage.CERTIFICATE_REQUEST, StageStatus.IN_PROGRESS.value, "Waiting…")
        self.log.add(f"Certificate request sent to the CA at {client.settings.ca_host}")
        self._tasks.run(
            client.obtain_certificate,
            on_success=self._certificate_received,
            on_failure=self._certificate_failed,
        )

    def _certificate_received(self, certificate: object) -> None:
        self.stages.set_stage(
            Stage.CERTIFICATE_REQUEST, StageStatus.COMPLETED.value, "Certificate received"
        )
        self.own_certificate_info.set_values(
            {
                **certificate_fields(certificate),
                "Verification status": "Verified: issued by the trusted CA for this client's key",
            }
        )
        self.log.add("Certificate received and verified against the trusted CA", "success")
        self.trust_notice.show_message("Certificate received and verified.", "success")
        self._refresh()

    def _certificate_failed(self, error: Exception) -> None:
        self.stages.set_stage(Stage.CERTIFICATE_REQUEST, StageStatus.FAILED.value, str(error))
        self.log.add(f"Certificate request failed: {error}", "error")
        self.trust_notice.show_message(f"Certificate request failed: {error}", "error")
        self._refresh()

    # --- the peer protocols ------------------------------------------------------------------

    def _peer_input_problem(self, *, connecting: bool) -> str | None:
        if not is_valid_subject_id(self.peer_id_edit.text().strip()):
            return "Enter a valid expected peer ID."
        return host_problem(self.peer_host_edit.text(), connecting=connecting)

    def _begin_connection(self) -> None:
        self.stages.reset(list(CONNECTION_STAGES))
        self.peer_certificate_info.set_values(None)
        self._active_stage = None

    def _establish(self) -> None:
        client = self._client
        problem = self._peer_input_problem(connecting=True)
        if client is None or client.certificate is None:
            problem = "Request a certificate first."
        if problem:
            self.peer_notice.show_message(problem, "error")
            return
        self.peer_notice.clear_message()
        client.settings = self._use_settings()
        self._begin_connection()
        self._connecting, self._cancelling = True, False
        host, port = client.settings.responder_host, client.settings.responder_port
        self.log.add(f"Connecting to {host}:{port}")
        self._tasks.run(
            lambda: client.open_secure_session(self._on_exchange, self._on_progress),
            on_success=self._session_opened,
            on_failure=self._session_failed,
        )

    def _session_opened(self, channel: SecureChannel) -> None:
        """Client A: the ready message of B was verified, so B accepted the Session Key."""
        self._connecting = False
        self.peer_notice.show_message(
            "Secure session ready: Client B accepted the Session Key. "
            "You can send messages in the Secure Messaging tab.",
            "success",
        )
        self._attach_channel(channel)
        self._sessions.run(lambda: channel.run(self._channel_handler(channel)))

    def _session_failed(self, error: Exception) -> None:
        self._connecting = False
        message = self._fail_text(error)
        self._apply(failure_update(self._active_stage or Stage.CERTIFICATE_EXCHANGE, message))
        self.peer_notice.show_message(f"Protocol failed: {message}", "error")
        self._refresh()

    def _cancel(self) -> None:
        if self._client is not None and self._connecting:
            self._cancelling = True
            self._client.cancel()

    def _start_listening(self) -> None:
        client = self._client
        problem = self._peer_input_problem(connecting=False)
        if client is None or client.certificate is None:
            problem = "Request a certificate first."
        if problem:
            self.peer_notice.show_message(problem, "error")
            return
        self.peer_notice.clear_message()
        client.settings = self._use_settings()
        self._tasks.run(
            lambda: client.start_responder(
                self._on_exchange_result,
                self._on_master_key_result,
                self._on_progress,
                self._on_session_key_result,
                self._on_secure_session,
            ),
            on_success=self._listening,
            on_failure=self._listen_failed,
        )

    def _listening(self, server: Server) -> None:
        self._server = server
        host, port = server.address
        self.listener_badge.set_status("Listening", "success")
        self.log.add(f"Listening on {host}:{port} for Client A", "success")
        self.peer_notice.show_message(f"Waiting for Client A on {host}:{port}.", "info")
        self._refresh()

    def _listen_failed(self, error: Exception) -> None:
        self.listener_badge.set_status("Error", "error")
        self.log.add(f"Cannot listen: {error}", "error")
        self.peer_notice.show_message(f"Cannot listen: {error}", "error")
        self._refresh()

    def _stop_listening(self) -> None:
        server, self._server = self._server, None
        if server is None:
            return
        self.listener_badge.set_status("Stopping", "warning")
        self._tasks.run(server.shutdown, on_success=self._stopped, on_failure=self._stopped)

    def _stopped(self, _result: object) -> None:
        self.listener_badge.set_status("Not listening", "muted")
        self.log.add("Stopped listening", "warning")
        self.peer_notice.clear_message()
        self._refresh()

    # --- reports of the backend (these run in backend threads: only emit signals) -------------

    def _on_trace(self, direction: str, message_type: str) -> None:
        update = trace_update(self._role, direction, message_type)
        if update is not None:
            self.update_received.emit(update)

    def _on_progress(self, text: str) -> None:
        self.update_received.emit(progress_update(text))

    def _on_exchange(self, _certificate: object) -> None:
        self.update_received.emit(certificate_verified_update())

    def _on_exchange_result(self, result: object) -> None:
        if isinstance(result, Exception):
            self.update_received.emit(failure_update(Stage.CERTIFICATE_EXCHANGE, str(result)))
        else:
            self._on_exchange(result)

    def _on_master_key_result(self, result: object) -> None:
        if isinstance(result, Exception):
            self.update_received.emit(failure_update(Stage.MASTER_KEY, str(result)))

    def _on_session_key_result(self, result: object) -> None:
        if isinstance(result, Exception):
            self.update_received.emit(failure_update(Stage.SESSION_KEY, str(result)))

    def _on_secure_session(self, result: object):
        """Client B (server thread): hand the channel to the window, return its message handler."""
        if isinstance(result, Exception):
            self.update_received.emit(failure_update(Stage.SECURE_MESSAGING, str(result)))
            return None
        self.secure_session_ready.emit(result)
        return self._channel_handler(result)

    def _channel_handler(self, channel: SecureChannel):
        return lambda event: self.channel_event.emit((channel, event))

    # --- the secure session (these run in the GUI thread) ------------------------------------

    @Slot(object)
    def _attach_channel(self, channel: SecureChannel) -> None:
        if self._channel is not None and self._channel.ready:
            self.log.add("A second secure session was refused: one session is active", "warning")
            channel.close()
            return
        self._channel = channel
        self.messaging.new_conversation()
        peer = self.peer_id_edit.text().strip()
        self.messaging.set_session(True, "Secure session ready", "success", peer)
        self.log.add("Secure session ready", "success")
        self.tabs.setCurrentWidget(self.messaging)
        self._refresh()

    @Slot(object)
    def _on_channel_event(self, item: tuple) -> None:
        channel, event = item
        if channel is not self._channel:
            return
        if isinstance(event, Incoming):
            self.log.add(f"Authentication tag verified (sequence {event.sequence})", "success")
            self.log.add(f"Message decrypted (sequence {event.sequence})")
            self.messaging.add_received(event.sequence, event.text)
            return
        self._channel = None
        if event.kind == KIND_REJECTED:
            self.log.add(f"Message rejected: {event.reason}", "error")
            self.stages.set_stage(Stage.SECURE_MESSAGING, StageStatus.FAILED.value, event.reason)
        else:  # the stage was completed, but the session it describes is over now
            self.stages.set_stage(
                Stage.SECURE_MESSAGING,
                StageStatus.COMPLETED.value,
                f"Session ended: {event.reason}",
            )
        self.log.add("Session disconnected", "warning")
        self.messaging.set_session(False, "Session disconnected", "warning", None)
        self.messaging.notice.show_message(
            f"The secure session ended: {event.reason}. Messages cannot be sent any more.",
            "error" if event.kind == KIND_REJECTED else "warning",
        )
        self._refresh()

    def _send_message(self, text: str) -> None:
        channel = self._channel
        if channel is None or not channel.ready:
            self.messaging.notice.show_message("There is no secure session.", "error")
            return
        try:
            validate_text(text)
        except InvalidMessageText as error:
            self.messaging.notice.show_message(str(error), "error")
            return
        self.messaging.notice.clear_message()
        self._sending = True
        self.messaging.set_sending(True)
        self._sessions.run(
            lambda: channel.send_text(text),
            on_success=lambda sequence: self._message_sent(channel, sequence, text),
            on_failure=self._send_failed,
        )

    def _message_sent(self, channel: SecureChannel, sequence: int, text: str) -> None:
        self._sending = False
        self.messaging.set_sending(False)
        if channel is not self._channel:
            return
        self.messaging.input.clear()
        self.log.add(f"Message encrypted (sequence {sequence})")
        self.log.add(f"Encrypted message sent (sequence {sequence})", "success")
        self.messaging.add_sent(sequence, text)

    def _send_failed(self, error: Exception) -> None:
        self._sending = False
        self.messaging.set_sending(False)
        self.log.add(f"Message not sent: {error}", "error")
        self.messaging.notice.show_message(f"Message not sent: {error}", "error")

    def _disconnect(self) -> None:
        channel = self._channel
        if channel is not None:
            self.log.add("Disconnecting the secure session")
            self._sessions.run(channel.close)

    @Slot(object)
    def _apply(self, update: Update) -> None:
        if update.restart:
            self._begin_connection()
        if update.stage is not None and update.status is not None:
            current = self.stages.status_of(update.stage)
            moving_back = update.status is StageStatus.IN_PROGRESS and current in (
                StageStatus.COMPLETED.value,
                StageStatus.FAILED.value,
            )
            if not moving_back:
                self.stages.set_stage(update.stage, update.status.value, update.detail)
            if update.status is StageStatus.IN_PROGRESS:
                self._active_stage = update.stage
        self.log.add(update.text, update.level)
        if update.stage is Stage.CERTIFICATE_EXCHANGE and update.status is StageStatus.COMPLETED:
            self._show_peer_certificate()

    def _show_peer_certificate(self) -> None:
        client = self._client
        certificate = None if client is None else client.peer_certificate
        if certificate is not None:
            self.peer_certificate_info.set_values(
                {
                    **certificate_fields(certificate),
                    "Verification status": "Verified against the trusted CA "
                    "(signature, validity, subject and key usage)",
                }
            )

    # --- display -----------------------------------------------------------------------------

    def _refresh(self) -> None:
        busy = self._tasks.busy
        client = self._client
        keys = client is not None
        certificate = keys and client.certificate is not None
        listening = self._server is not None
        in_session = self._channel is not None
        self.generate_button.setEnabled(not busy and not listening and not in_session)
        self.copy_button.setEnabled(keys)
        self.verify_button.setEnabled(keys and not busy)
        self.request_button.setEnabled(keys and self._ca_trusted and not busy)
        if self._role == ROLE_A:
            self.establish_button.setEnabled(certificate and not busy and not in_session)
            self.cancel_button.setEnabled(self._connecting)
        else:
            self.listen_button.setEnabled(certificate and not listening and not busy)
            self.stop_listen_button.setEnabled(listening and not busy)
        for widget in (self.peer_host_edit, self.peer_port_spin):
            widget.setEnabled(not busy and not listening)

    def closeEvent(self, event: QCloseEvent) -> None:
        """Close the connection, stop the listener and wait for the workers before leaving."""
        self._cancelling = True
        if self._client is not None:
            self._client.cancel()
        channel, self._channel = self._channel, None
        if channel is not None:
            channel.close()
        server, self._server = self._server, None
        self._tasks.shutdown()
        if server is not None:
            server.shutdown()
        self._sessions.shutdown()
        super().closeEvent(event)


EXIT_GUI_ERROR = 1


def run_gui(role: str, config_path: Path) -> int:
    """Open the window of Client A or Client B. The settings file is optional."""
    try:
        application = theme.create_application(sys.argv[:1])
    except theme.QtEnvironmentError as error:
        print(f"Cannot open the window: {error}", file=sys.stderr)
        return EXIT_GUI_ERROR
    settings, notice = None, None
    if config_path.exists():
        try:
            settings = load_client_settings(config_path, role)
        except SettingsError as error:
            notice = f"The settings file was ignored: {error}"
    window = ClientWindow(role, settings, notice)
    window.show()
    return application.exec()
