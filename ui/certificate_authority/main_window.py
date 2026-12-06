"""The Certificate Authority window. It shows and controls `CAService`; it holds no cryptography."""

import sys
from pathlib import Path

from PySide6.QtCore import QLocale, Signal, Slot
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QDoubleSpinBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QSpinBox,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from apps.certificate_authority.service import CAEvent, CAService, CAServiceError, CAState
from apps.certificate_authority.settings import (
    MAX_CONNECTIONS_LIMIT,
    MAX_PORT,
    MAX_TIMEOUT_SECONDS,
    CASettings,
    SettingsError,
    load_settings,
)
from core.certificates.constants import MAX_CLIENT_VALIDITY_DAYS
from ui.common import theme
from ui.common.widgets import (
    ActivityLog,
    Badge,
    Card,
    InfoGrid,
    Notice,
    StatCard,
    certificate_fields,
    copy_to_clipboard,
    fill_table,
    format_time,
    make_button,
    make_table,
    muted_label,
    row_of,
)
from ui.common.workers import TaskGroup

STATE_KINDS = {
    CAState.OFFLINE: "muted",
    CAState.STARTING: "warning",
    CAState.ONLINE: "success",
    CAState.STOPPING: "warning",
    CAState.ERROR: "error",
}
CERTIFICATE_ROWS = [
    "Issuer",
    "Subject ID",
    "Public key algorithm",
    "Fingerprint (SHA-256)",
    "Valid from",
    "Valid until",
    "Serial number",
]


def _page(*widgets: QWidget) -> QWidget:
    page = QWidget()
    page.setObjectName("page")
    layout = QVBoxLayout(page)
    layout.setContentsMargins(0, 14, 0, 0)
    layout.setSpacing(14)
    for widget in widgets:
        layout.addWidget(widget)
    return page


class CAWindow(QMainWindow):
    event_received = Signal(object)  # a CAEvent, possibly from a server thread

    def __init__(self, settings: CASettings | None = None, notice: str | None = None) -> None:
        super().__init__()
        settings = settings or CASettings()
        self.setWindowTitle("Certificate Authority — Network Security Project")
        self.resize(1180, 780)
        self.setMinimumSize(920, 640)
        self._service = CAService(settings.enrolled_clients, on_event=self.event_received.emit)
        self._tasks = TaskGroup(self)
        self._pending: CAState | None = None  # Starting or Stopping while a task runs
        self._build(settings)
        self.event_received.connect(self._on_event)
        self._tasks.changed.connect(self._refresh)
        if notice:
            self.log.add(notice, "warning")
        self._refresh()

    # --- construction ------------------------------------------------------------------------

    def _build(self, settings: CASettings) -> None:
        central = QWidget()
        central.setObjectName("page")
        layout = QVBoxLayout(central)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(6)
        header = QHBoxLayout()
        title = QLabel("Certificate Authority")
        title.setObjectName("pageTitle")
        self.state_badge = Badge("Offline", "muted")
        header.addWidget(title)
        header.addWidget(self.state_badge)
        header.addStretch()
        layout.addLayout(header)
        layout.addWidget(muted_label("Issues X.509 certificates to enrolled clients only."))
        self.tabs = QTabWidget()
        self.tabs.tabBar().setDrawBase(False)
        self.log = ActivityLog()
        self.tabs.addTab(self._overview_tab(settings), "Overview")
        self.tabs.addTab(self._enrollment_tab(), "Client Enrollment")
        self.tabs.addTab(self._certificate_tab(), "CA Certificate")
        self.tabs.addTab(self._issued_tab(), "Issued Certificates")
        layout.addWidget(self.tabs, 1)
        self.setCentralWidget(central)

    def _overview_tab(self, settings: CASettings) -> QWidget:
        status = Card("Server status")
        self.status_label = QLabel("Offline")
        self.status_label.setObjectName("statValue")
        self.address_label = muted_label("Not listening", wrap=False)
        status.body.addWidget(self.status_label)
        status.body.addWidget(self.address_label)
        self.issued_card = StatCard("Issued certificates")
        self.enrolled_card = StatCard("Enrolled clients")
        self.rejected_card = StatCard("Rejected requests")
        stats = QHBoxLayout()
        stats.setSpacing(14)
        for card in (status, self.issued_card, self.enrolled_card, self.rejected_card):
            stats.addWidget(card, 1)

        config = Card("Server Configuration", "The CA creates a new key every time it starts.")
        self.host_edit = QLineEdit(settings.host)
        self.port_spin = QSpinBox()
        self.port_spin.setRange(1, MAX_PORT)
        self.port_spin.setValue(max(1, settings.port))
        self.timeout_spin = QDoubleSpinBox()
        self.timeout_spin.setRange(1, MAX_TIMEOUT_SECONDS)
        self.timeout_spin.setLocale(QLocale(QLocale.Language.English))
        self.timeout_spin.setDecimals(1)
        self.timeout_spin.setSuffix(" s")
        self.timeout_spin.setValue(settings.timeout_seconds)
        self.connections_spin = QSpinBox()
        self.connections_spin.setRange(1, MAX_CONNECTIONS_LIMIT)
        self.connections_spin.setValue(settings.max_connections)
        self.validity_spin = QSpinBox()
        self.validity_spin.setRange(1, MAX_CLIENT_VALIDITY_DAYS)
        self.validity_spin.setSuffix(" days")
        self.validity_spin.setValue(settings.client_validity_days)
        form = QGridLayout()
        form.setHorizontalSpacing(12)
        form.setVerticalSpacing(8)
        form.setColumnStretch(1, 1)
        for row, (name, widget) in enumerate(
            [
                ("Host address", self.host_edit),
                ("Port", self.port_spin),
                ("Connection timeout", self.timeout_spin),
                ("Maximum connections", self.connections_spin),
                ("Certificate validity", self.validity_spin),
            ]
        ):
            label = QLabel(name)
            label.setProperty("role", "fieldName")
            form.addWidget(label, row, 0)
            form.addWidget(widget, row, 1)
        config.body.addLayout(form)
        self.start_button = make_button("Start Server", "primary")
        self.stop_button = make_button("Stop Server", "danger")
        self.start_button.clicked.connect(self._start)
        self.stop_button.clicked.connect(self._stop)
        config.body.addLayout(row_of(self.start_button, self.stop_button))
        self.server_notice = Notice()
        config.body.addWidget(self.server_notice)
        config.body.addStretch()

        log_card = Card("Activity Log")
        log_card.body.addWidget(self.log, 1)
        columns = QHBoxLayout()
        columns.setSpacing(14)
        columns.addWidget(config, 2)
        columns.addWidget(log_card, 3)
        container = QWidget()
        container.setObjectName("page")
        container_layout = QVBoxLayout(container)
        container_layout.setContentsMargins(0, 14, 0, 0)
        container_layout.setSpacing(14)
        container_layout.addLayout(stats)
        container_layout.addLayout(columns, 1)
        return container

    def _enrollment_tab(self) -> QWidget:
        form_card = Card(
            "Enroll a client",
            "Enter the Subject ID and the public key fingerprint that the client gave you over "
            "a trusted channel. The CA certifies only these exact keys.",
        )
        self.subject_edit = QLineEdit()
        self.subject_edit.setPlaceholderText("e.g. client-a")
        self.fingerprint_edit = QLineEdit()
        self.fingerprint_edit.setProperty("mono", True)
        self.fingerprint_edit.setPlaceholderText(
            "64 hexadecimal digits (SHA-256 of the public key)"
        )
        self.add_button = make_button("Add client", "primary")
        self.add_button.clicked.connect(self._add_client)
        self.subject_edit.returnPressed.connect(self._add_client)
        self.fingerprint_edit.returnPressed.connect(self._add_client)
        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setColumnStretch(1, 1)
        for row, (name, widget) in enumerate(
            [("Subject ID", self.subject_edit), ("Public key fingerprint", self.fingerprint_edit)]
        ):
            label = QLabel(name)
            label.setProperty("role", "fieldName")
            grid.addWidget(label, row, 0)
            grid.addWidget(widget, row, 1)
        form_card.body.addLayout(grid)
        form_card.body.addLayout(row_of(self.add_button))
        self.enroll_notice = Notice()
        form_card.body.addWidget(self.enroll_notice)

        table_card = Card("Enrolled clients")
        self.enrolled_table = make_table(["Subject ID", "Public key fingerprint"])
        self.remove_button = make_button("Remove selected", "danger")
        self.remove_button.clicked.connect(self._remove_client)
        self.lock_label = muted_label("")
        table_card.body.addWidget(self.enrolled_table, 1)
        table_card.body.addLayout(row_of(self.remove_button))
        table_card.body.addWidget(self.lock_label)
        return _page(form_card, table_card)

    def _certificate_tab(self) -> QWidget:
        card = Card("CA certificate", "The public certificate that clients must trust.")
        self.certificate_info = InfoGrid(CERTIFICATE_ROWS, mono=("Fingerprint (SHA-256)",))
        self.export_button = make_button("Export CA Certificate…", "primary")
        self.copy_button = make_button("Copy fingerprint")
        self.export_button.clicked.connect(self._export)
        self.copy_button.clicked.connect(self._copy_fingerprint)
        self.certificate_notice = Notice()
        card.body.addWidget(self.certificate_info)
        card.body.addLayout(row_of(self.export_button, self.copy_button))
        card.body.addWidget(self.certificate_notice)
        card.body.addWidget(
            muted_label(
                "Give the file and the fingerprint to the clients over a trusted channel. "
                "The CA private key stays in memory: it cannot be shown or exported."
            )
        )
        card.body.addStretch()
        return _page(card)

    def _issued_tab(self) -> QWidget:
        card = Card("Issued certificates", "Certificates issued since the server was started.")
        self.issued_table = make_table(
            [
                "Subject ID",
                "Serial number",
                "Public key fingerprint",
                "Issued",
                "Validity",
                "Status",
            ]
        )
        card.body.addWidget(self.issued_table, 1)
        return _page(card)

    # --- actions -----------------------------------------------------------------------------

    def _settings_from_form(self) -> CASettings | None:
        host = self.host_edit.text().strip()
        if not host:
            self.server_notice.show_message("Enter the host address to listen on.", "error")
            return None
        return CASettings(
            host=host,
            port=self.port_spin.value(),
            timeout_seconds=self.timeout_spin.value(),
            max_connections=self.connections_spin.value(),
            client_validity_days=self.validity_spin.value(),
        )

    def _start(self) -> None:
        settings = self._settings_from_form()
        if settings is None:
            return
        self.server_notice.clear_message()
        self._pending = CAState.STARTING
        self._tasks.run(
            lambda: self._service.start(settings),
            on_success=self._started,
            on_failure=self._start_failed,
        )
        self._refresh()

    def _started(self, address: tuple[str, int]) -> None:
        self._pending = None
        self.server_notice.show_message(
            f"Online on {address[0]}:{address[1]}. Export the CA certificate for the clients.",
            "success",
        )
        self._refresh()

    def _start_failed(self, error: Exception) -> None:
        self._pending = None
        self.server_notice.show_message(f"The server did not start: {error}", "error")
        self._refresh()

    def _stop(self) -> None:
        self.server_notice.clear_message()
        self._pending = CAState.STOPPING
        self._tasks.run(self._service.stop, on_success=self._stopped, on_failure=self._stopped)
        self._refresh()

    def _stopped(self, _result: object) -> None:
        self._pending = None
        self.server_notice.show_message(
            "Offline. Starting again creates a new CA key: clients must trust the new CA "
            "certificate.",
            "warning",
        )
        self._refresh()

    def _add_client(self) -> None:
        if not self.add_button.isEnabled():
            return
        try:
            self._service.add_client(self.subject_edit.text(), self.fingerprint_edit.text())
        except CAServiceError as error:
            self.enroll_notice.show_message(str(error), "error")
            return
        self.subject_edit.clear()
        self.fingerprint_edit.clear()
        self.enroll_notice.show_message("Client enrolled.", "success")

    def _remove_client(self) -> None:
        row = self.enrolled_table.currentRow()
        item = self.enrolled_table.item(row, 0) if row >= 0 else None
        if item is None:
            self.enroll_notice.show_message("Select a client in the table first.", "warning")
            return
        try:
            self._service.remove_client(item.text())
        except CAServiceError as error:
            self.enroll_notice.show_message(str(error), "error")
            return
        self.enroll_notice.show_message(f"{item.text()} removed.", "success")

    def _export(self) -> None:
        if self._service.ca_certificate is None:
            self.certificate_notice.show_message("Start the server first.", "warning")
            return
        name, _ = QFileDialog.getSaveFileName(
            self, "Export CA certificate", "ca.pem", "PEM certificate (*.pem)"
        )
        if not name:
            return
        try:
            self._service.export_ca_certificate(Path(name))
        except CAServiceError as error:
            self.certificate_notice.show_message(str(error), "error")
            return
        self.certificate_notice.show_message(f"Public certificate written to {name}.", "success")

    def _copy_fingerprint(self) -> None:
        fingerprint = self._service.ca_fingerprint
        if fingerprint is None:
            self.certificate_notice.show_message("Start the server first.", "warning")
            return
        copy_to_clipboard(fingerprint)
        self.certificate_notice.show_message("Fingerprint copied to the clipboard.", "success")

    # --- events and display ------------------------------------------------------------------

    @Slot(object)
    def _on_event(self, event: CAEvent) -> None:
        self.log.add(event.text, event.level)
        self._refresh()

    def _refresh(self) -> None:
        service, busy = self._service, self._tasks.busy
        state = service.state
        shown = self._pending or state
        self.state_badge.set_status(shown.value, STATE_KINDS[shown])
        self.status_label.setText(shown.value)
        address = service.address if state is CAState.ONLINE else None
        self.address_label.setText(
            f"Listening on {address[0]}:{address[1]}" if address else "Not listening"
        )

        idle = state in (CAState.OFFLINE, CAState.ERROR) and not busy
        self.start_button.setEnabled(idle)
        self.stop_button.setEnabled(state is CAState.ONLINE and not busy)
        for widget in (
            self.host_edit,
            self.port_spin,
            self.timeout_spin,
            self.connections_spin,
            self.validity_spin,
        ):
            widget.setEnabled(idle)
        editable = service.can_edit_enrollment and not busy
        for widget in (
            self.subject_edit,
            self.fingerprint_edit,
            self.add_button,
            self.remove_button,
        ):
            widget.setEnabled(editable)
        self.lock_label.setText(
            ""
            if editable
            else "Enrollment is locked while the server runs. Stop the server to change it; "
            "the next start creates a new CA key."
        )

        enrolled = service.enrolled
        self.issued_card.set_value(len(service.issued))
        self.enrolled_card.set_value(len(enrolled))
        self.rejected_card.set_value(service.rejected_count)
        fill_table(self.enrolled_table, [[name, fp] for name, fp in sorted(enrolled.items())])
        fill_table(
            self.issued_table,
            [
                [
                    record.subject_id,
                    f"{record.serial_number:x}",
                    record.fingerprint,
                    format_time(record.issued_at),
                    f"{format_time(record.not_before)} → {format_time(record.not_after)}",
                    record.status(),
                ]
                for record in service.issued
            ],
        )
        certificate = service.ca_certificate
        self.certificate_info.set_values(certificate_fields(certificate) if certificate else None)
        self.export_button.setEnabled(certificate is not None)
        self.copy_button.setEnabled(certificate is not None)

    def closeEvent(self, event: QCloseEvent) -> None:
        """Stop the server and wait for the worker threads before the window goes away."""
        self._tasks.shutdown()
        self._service.stop()
        self._tasks.shutdown()
        super().closeEvent(event)


EXIT_GUI_ERROR = 1


def run_gui(config_path: Path) -> int:
    """Open the CA window. The settings file is optional; its enrolled clients are a start."""
    try:
        application = theme.create_application(sys.argv[:1])
    except theme.QtEnvironmentError as error:
        print(f"Cannot open the window: {error}", file=sys.stderr)
        return EXIT_GUI_ERROR
    settings, notice = None, None
    if config_path.exists():
        try:
            settings = load_settings(config_path)
        except SettingsError as error:
            notice = f"The settings file was ignored: {error}"
    window = CAWindow(settings, notice)
    window.show()
    return application.exec()
