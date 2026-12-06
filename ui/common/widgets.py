"""Small building blocks shared by the three windows."""

from collections.abc import Mapping
from datetime import datetime

from cryptography import x509
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QGuiApplication, QTextCharFormat
from PySide6.QtWidgets import (
    QAbstractItemView,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.crypto.hashing import public_key_fingerprint
from ui.common import theme

LOG_COLORS = {
    "info": theme.TEXT,
    "success": theme.SUCCESS,
    "warning": theme.WARNING,
    "error": theme.DANGER,
}
STATUS_KINDS = {
    "Pending": "muted",
    "In Progress": "warning",
    "Completed": "success",
    "Failed": "error",
}
MAX_LOG_LINES = 2000


def set_property(widget: QWidget, name: str, value: object) -> None:
    """Set a style-sheet property and make Qt apply the matching rules again."""
    widget.setProperty(name, value)
    widget.style().unpolish(widget)
    widget.style().polish(widget)


def make_button(text: str, kind: str | None = None) -> QPushButton:
    button = QPushButton(text)
    button.setCursor(Qt.CursorShape.PointingHandCursor)
    if kind:
        button.setProperty("kind", kind)
    return button


def copy_to_clipboard(text: str) -> None:
    QGuiApplication.clipboard().setText(text)


def muted_label(text: str, *, wrap: bool = True) -> QLabel:
    label = QLabel(text)
    label.setProperty("role", "muted")
    label.setWordWrap(wrap)
    return label


class Card(QFrame):
    """A titled box. Put widgets into `body`."""

    def __init__(self, title: str, subtitle: str | None = None) -> None:
        super().__init__()
        self.setObjectName("card")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 14)
        layout.setSpacing(8)
        self.title_label = QLabel(title)
        self.title_label.setObjectName("cardTitle")
        layout.addWidget(self.title_label)
        if subtitle:
            subtitle_label = QLabel(subtitle)
            subtitle_label.setObjectName("cardSubtitle")
            subtitle_label.setWordWrap(True)
            layout.addWidget(subtitle_label)
        self.body = QVBoxLayout()
        self.body.setSpacing(8)
        layout.addLayout(self.body)


class Badge(QLabel):
    """A small colored status text: success (green), error (red), warning (yellow), info, muted."""

    def __init__(self, text: str = "", kind: str = "muted") -> None:
        super().__init__(text)
        self.setObjectName("badge")
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_status(text, kind)

    def set_status(self, text: str, kind: str) -> None:
        self.setText(text)
        set_property(self, "kind", kind)


class Notice(QLabel):
    """A one-line message under a form. Hidden when there is nothing to say."""

    def __init__(self) -> None:
        super().__init__()
        self.setProperty("role", "notice")
        self.setWordWrap(True)
        self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.hide()

    def show_message(self, text: str, kind: str = "info") -> None:
        self.setText(text)
        set_property(self, "kind", kind)
        self.show()

    def clear_message(self) -> None:
        self.setText("")
        self.hide()


class StatCard(Card):
    def __init__(self, title: str) -> None:
        super().__init__(title)
        self.value_label = QLabel("0")
        self.value_label.setObjectName("statValue")
        self.body.addWidget(self.value_label)

    def set_value(self, value: object) -> None:
        self.value_label.setText(str(value))


class InfoGrid(QWidget):
    """Names and values in two columns. Values can be selected and copied."""

    def __init__(self, names: list[str], *, mono: tuple[str, ...] = ()) -> None:
        super().__init__()
        self.setObjectName("page")
        grid = QGridLayout(self)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(6)
        grid.setColumnStretch(1, 1)
        self._values: dict[str, QLabel] = {}
        for row, name in enumerate(names):
            label = QLabel(name)
            label.setProperty("role", "fieldName")
            label.setAlignment(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
            value = QLabel("—")
            value.setWordWrap(True)
            value.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            if name in mono:
                value.setProperty("role", "mono")
            grid.addWidget(label, row, 0, Qt.AlignmentFlag.AlignTop)
            grid.addWidget(value, row, 1)
            self._values[name] = value

    def set_values(self, values: Mapping[str, str] | None) -> None:
        for name, label in self._values.items():
            label.setText((values or {}).get(name, "—"))

    def text_of(self, name: str) -> str:
        return self._values[name].text()


class ActivityLog(QPlainTextEdit):
    """A read-only log with a time, a color for the level and the newest line at the bottom."""

    def __init__(self) -> None:
        super().__init__()
        self.setReadOnly(True)
        self.setMaximumBlockCount(MAX_LOG_LINES)
        self.setLineWrapMode(QPlainTextEdit.LineWrapMode.WidgetWidth)

    def add(self, text: str, level: str = "info") -> None:
        cursor = self.textCursor()
        cursor.movePosition(cursor.MoveOperation.End)
        stamp = QTextCharFormat()
        stamp.setForeground(QColor(theme.TEXT_MUTED))
        body = QTextCharFormat()
        body.setForeground(QColor(LOG_COLORS.get(level, theme.TEXT)))
        if not self.document().isEmpty():
            cursor.insertBlock()
        cursor.insertText(datetime.now().strftime("%H:%M:%S  "), stamp)
        cursor.insertText(text, body)
        self.setTextCursor(cursor)
        self.ensureCursorVisible()


class StageList(QWidget):
    """The stages of a process: a number, a name with a short detail below it, and a status."""

    def __init__(self, stages: list[tuple[object, str]]) -> None:
        super().__init__()
        self.setObjectName("page")
        grid = QGridLayout(self)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(7)
        grid.setColumnStretch(1, 1)
        self._rows: dict[object, tuple[Badge, QLabel]] = {}
        self._order = [key for key, _ in stages]
        for row, (key, name) in enumerate(stages):
            number = QLabel(f"{row + 1}.")
            number.setProperty("role", "muted")
            title = QLabel(name)
            detail = QLabel("")
            detail.setProperty("role", "muted")
            detail.setWordWrap(True)
            detail.hide()
            texts = QVBoxLayout()
            texts.setSpacing(1)
            texts.addWidget(title)
            texts.addWidget(detail)
            badge = Badge("Pending", "muted")
            badge.setMinimumWidth(92)
            grid.addWidget(number, row, 0, Qt.AlignmentFlag.AlignTop)
            grid.addLayout(texts, row, 1)
            grid.addWidget(badge, row, 2, Qt.AlignmentFlag.AlignTop)
            self._rows[key] = (badge, detail)

    def set_stage(self, key: object, status: str, detail: str | None = None) -> None:
        badge, label = self._rows[key]
        badge.set_status(status, STATUS_KINDS[status])
        if detail is not None or status == "Pending":
            label.setText(detail or "")
            label.setVisible(bool(detail))

    def status_of(self, key: object) -> str:
        return self._rows[key][0].text()

    def detail_of(self, key: object) -> str:
        return self._rows[key][1].text()

    def reset(self, keys: list[object] | None = None) -> None:
        for key in keys if keys is not None else self._order:
            self.set_stage(key, "Pending", "")


def make_table(headers: list[str], *, stretch_last: bool = True) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.setAlternatingRowColors(True)
    table.verticalHeader().hide()
    table.setShowGrid(False)
    table.horizontalHeader().setStretchLastSection(stretch_last)
    table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    return table


def fill_table(table: QTableWidget, rows: list[list[str]]) -> None:
    table.setRowCount(len(rows))
    for row, values in enumerate(rows):
        for column, value in enumerate(values):
            table.setItem(row, column, QTableWidgetItem(value))
    table.resizeColumnsToContents()


def row_of(*widgets: QWidget, stretch: bool = True) -> QHBoxLayout:
    """Widgets side by side. With `stretch` they keep their natural width (buttons)."""
    layout = QHBoxLayout()
    layout.setSpacing(8)
    for widget in widgets:
        layout.addWidget(widget)
    if stretch:
        layout.addStretch()
    return layout


def format_time(moment: datetime) -> str:
    return moment.strftime("%Y-%m-%d %H:%M UTC")


def grouped(hexadecimal: str, size: int = 16) -> str:
    """A long hexadecimal text in groups, so that it can wrap. Spaces are ignored wherever a
    fingerprint is entered."""
    return " ".join(hexadecimal[i : i + size] for i in range(0, len(hexadecimal), size))


def certificate_fields(certificate: x509.Certificate) -> dict[str, str]:
    """The public fields of a certificate for display. A certificate holds no secret."""
    public_key = certificate.public_key()
    return {
        "Subject ID": certificate.subject.rfc4514_string().removeprefix("CN="),
        "Issuer": certificate.issuer.rfc4514_string().removeprefix("CN="),
        "Serial number": grouped(f"{certificate.serial_number:x}", 8),
        "Public key algorithm": f"RSA-{public_key.key_size}",
        "Fingerprint (SHA-256)": grouped(public_key_fingerprint(public_key)),
        "Valid from": format_time(certificate.not_valid_before_utc),
        "Valid until": format_time(certificate.not_valid_after_utc),
    }
