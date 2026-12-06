"""Helpers that drive the windows the way a user does (clicks and typing, then waiting)."""

import re
from pathlib import Path

from PySide6.QtWidgets import (
    QFileDialog,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
)

from apps.client_common.events import Stage
from core.networking.constants import LOOPBACK_HOST

HEX_64 = re.compile(r"[0-9a-f]{64}")
NO_VALUE = "—"


def all_texts(window) -> str:
    """Everything that a window shows as text."""
    parts = [window.windowTitle()]
    parts += [label.text() for label in window.findChildren(QLabel)]
    parts += [edit.text() for edit in window.findChildren(QLineEdit)]
    parts += [button.text() for button in window.findChildren(QPushButton)]
    parts += [log.toPlainText() for log in window.findChildren(QPlainTextEdit)]
    for table in window.findChildren(QTableWidget):
        for row in range(table.rowCount()):
            parts += [table.item(row, column).text() for column in range(table.columnCount())]
    return "\n".join(parts)


def hex_values(text: str) -> set[str]:
    """64-digit hexadecimal values in a text (fingerprints are shown in groups with spaces)."""
    return set(HEX_64.findall(text.replace(" ", "")))


def click(button) -> None:
    assert button.isEnabled(), f"{button.text()!r} is disabled"
    button.click()


def stage_status(window, stage: Stage) -> str:
    return window.stages.status_of(stage)


def generate_keys(window, wait_for) -> str:
    click(window.generate_button)
    wait_for(lambda: window.fingerprint_edit.text() != "", "the key pair")
    return window.fingerprint_edit.text()


def enroll(ca_window, subject_id: str, fingerprint: str) -> None:
    ca_window.subject_edit.setText(subject_id)
    ca_window.fingerprint_edit.setText(fingerprint)
    click(ca_window.add_button)


def start_ca(ca_window, port: int, wait_for) -> None:
    ca_window.port_spin.setValue(port)
    click(ca_window.start_button)
    wait_for(lambda: ca_window.state_badge.text() == "Online", "the CA server")


def ca_fingerprint(ca_window) -> str:
    return ca_window.certificate_info.text_of("Fingerprint (SHA-256)").replace(" ", "")


def export_ca_certificate(ca_window, path: Path, monkeypatch) -> None:
    monkeypatch.setattr(
        QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(path), ""))
    )
    click(ca_window.export_button)


def trust_ca(window, pem: Path, fingerprint: str, port: int, wait_for, monkeypatch) -> None:
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(pem), ""))
    )
    window.ca_port_spin.setValue(port)
    click(window.browse_button)
    window.ca_fingerprint_edit.setText(fingerprint)
    click(window.verify_button)
    wait_for(
        lambda: stage_status(window, Stage.CA_TRUST) in ("Completed", "Failed"),
        "the CA verification",
    )


def request_certificate(window, wait_for) -> None:
    click(window.request_button)
    wait_for(
        lambda: stage_status(window, Stage.CERTIFICATE_REQUEST) in ("Completed", "Failed"),
        "the certificate request",
    )


def start_listening(b, port: int, wait_for) -> None:
    b.peer_host_edit.setText(LOOPBACK_HOST)
    b.peer_port_spin.setValue(port)
    click(b.listen_button)
    wait_for(lambda: b.listener_badge.text() == "Listening", "Client B to listen")


def establish(a, port: int, wait_for, *, stage=Stage.SECURE_MESSAGING) -> None:
    a.peer_port_spin.setValue(port)
    click(a.establish_button)
    wait_for(lambda: stage_status(a, stage) in ("Completed", "Failed"), "Client A's protocols")
