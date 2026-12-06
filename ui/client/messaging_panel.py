"""The Secure Messaging tab: status, the conversation, the input line and the buttons.

It shows what the window tells it. It sends and encrypts nothing itself. Sent messages are shown
as "Sent": the protocol has no delivery receipt, so "Delivered" is never shown.
"""

import re
from dataclasses import dataclass
from datetime import datetime

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from ui.common.widgets import Badge, Card, Notice, make_button, muted_label, row_of

ZERO_WIDTH_SPACE = "​"
BREAK_AFTER = re.compile(r"(\S{36})")
BUBBLE_MAX_WIDTH = 560


@dataclass(frozen=True)
class ShownMessage:
    sent: bool
    sequence: int
    text: str


def breakable(text: str) -> str:
    """For display only: allow a line break inside very long words."""
    return BREAK_AFTER.sub(rf"\1{ZERO_WIDTH_SPACE}", text)


class ConversationView(QScrollArea):
    """Messages as bubbles: yours on the right, the verified messages of the peer on the left."""

    def __init__(self) -> None:
        super().__init__()
        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        inner = QWidget()
        inner.setObjectName("conversation")
        self._layout = QVBoxLayout(inner)
        self._layout.setContentsMargins(10, 10, 10, 10)
        self._layout.setSpacing(8)
        self._layout.addStretch()
        self.setWidget(inner)
        self.setObjectName("conversationArea")
        bar = self.verticalScrollBar()
        bar.rangeChanged.connect(lambda _low, high: bar.setValue(high))  # keep the newest in view
        self._messages: list[ShownMessage] = []

    @property
    def messages(self) -> list[ShownMessage]:
        return list(self._messages)

    def add(self, text: str, *, sent: bool, sequence: int, status: str) -> None:
        self._messages.append(ShownMessage(sent, sequence, text))
        bubble = QFrame()
        bubble.setObjectName("bubbleSent" if sent else "bubbleReceived")
        bubble.setMaximumWidth(BUBBLE_MAX_WIDTH)
        layout = QVBoxLayout(bubble)
        layout.setContentsMargins(12, 8, 12, 8)
        layout.setSpacing(2)
        body = QLabel(breakable(text))
        body.setWordWrap(True)
        body.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        meta = QLabel(f"{datetime.now():%H:%M:%S} · {status}")
        meta.setProperty("role", "muted")
        layout.addWidget(body)
        layout.addWidget(meta)
        line = QHBoxLayout()
        if sent:
            line.addStretch()
        line.addWidget(bubble)
        if not sent:
            line.addStretch()
        self._layout.insertLayout(self._layout.count() - 1, line)

    def add_note(self, text: str) -> None:
        note = muted_label(text)
        note.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._layout.insertWidget(self._layout.count() - 1, note)

    def clear(self) -> None:
        self._messages.clear()
        while self._layout.count() > 1:
            item = self._layout.takeAt(0)
            if item.widget() is not None:
                item.widget().deleteLater()
            elif item.layout() is not None:
                while item.layout().count():
                    child = item.layout().takeAt(0)
                    if child.widget() is not None:
                        child.widget().deleteLater()


class MessagingPanel(QWidget):
    send_requested = Signal(str)
    disconnect_requested = Signal()

    def __init__(self) -> None:
        super().__init__()
        self.setObjectName("page")
        card = Card(
            "Secure Messaging",
            "Messages are encrypted with AES-256-GCM. The keys are derived from the Session Key, "
            "one for each direction. The history is kept in memory only.",
        )
        self.status_badge = Badge("No secure session", "muted")
        self.peer_label = QLabel("Peer: —")
        self.encryption_badge = Badge("Encryption: inactive", "muted")
        self.authentication_badge = Badge("Authentication: inactive", "muted")
        card.body.addLayout(
            row_of(
                self.status_badge,
                self.peer_label,
                self.encryption_badge,
                self.authentication_badge,
            )
        )
        self.conversation = ConversationView()
        self.conversation.setMinimumHeight(220)
        card.body.addWidget(self.conversation, 1)
        self.input = QLineEdit()
        self.input.setPlaceholderText("Type a message (up to 4096 bytes)")
        self.send_button = make_button("Send", "primary")
        self.disconnect_button = make_button("Disconnect", "danger")
        self.input.returnPressed.connect(self._request_send)
        self.send_button.clicked.connect(self._request_send)
        self.disconnect_button.clicked.connect(self.disconnect_requested.emit)
        entry = QHBoxLayout()
        entry.addWidget(self.input, 1)
        entry.addWidget(self.send_button)
        entry.addWidget(self.disconnect_button)
        card.body.addLayout(entry)
        self.notice = Notice()
        card.body.addWidget(self.notice)
        self.counter_label = muted_label("")
        card.body.addWidget(self.counter_label)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 8, 0, 0)
        layout.addWidget(card)
        self._sent = self._received = 0
        self.set_session(False, "No secure session", "muted", None)

    def _request_send(self) -> None:
        if self.send_button.isEnabled():
            self.send_requested.emit(self.input.text())

    def set_session(self, active: bool, status: str, kind: str, peer: str | None) -> None:
        self.status_badge.set_status(status, kind)
        self.peer_label.setText(f"Peer: {peer}" if peer else "Peer: —")
        self.encryption_badge.set_status(
            "AES-256-GCM, one key per direction" if active else "Encryption: inactive",
            "success" if active else "muted",
        )
        self.authentication_badge.set_status(
            "GCM tag checked on every message" if active else "Authentication: inactive",
            "success" if active else "muted",
        )
        self.input.setEnabled(active)
        self.send_button.setEnabled(active)
        self.disconnect_button.setEnabled(active)

    def set_sending(self, sending: bool) -> None:
        """Only one message is sent at a time from this window, so the order stays clear."""
        active = self.disconnect_button.isEnabled()
        self.send_button.setEnabled(active and not sending)

    def new_conversation(self) -> None:
        self.conversation.clear()
        self.notice.clear_message()
        self._sent = self._received = 0
        self._update_counter()

    def add_sent(self, sequence: int, text: str) -> None:
        self._sent += 1
        self.conversation.add(
            text, sent=True, sequence=sequence, status="Sent, encrypted (delivery is not confirmed)"
        )
        self._update_counter()

    def add_received(self, sequence: int, text: str) -> None:
        self._received += 1
        self.conversation.add(text, sent=False, sequence=sequence, status="Authenticated")
        self._update_counter()

    def _update_counter(self) -> None:
        self.counter_label.setText(f"Sent: {self._sent}   Received and verified: {self._received}")
