"""The CA window: input checks, button states, server control, enrollment and real counters."""

import socket

import pytest
from gui_lab import all_texts, click, enroll, export_ca_certificate, hex_values, start_ca
from PySide6.QtWidgets import QApplication

from apps.client_common.service import Client
from apps.client_common.settings import ROLE_A, ClientSettings
from core.certificates.exceptions import EnrollmentError
from core.certificates.serialization import certificate_to_pem
from core.networking.connection import Connection
from core.networking.constants import LOOPBACK_HOST
from core.networking.exceptions import NetworkError
from ui.certificate_authority.main_window import CAWindow

FINGERPRINT = "ab" * 32


@pytest.fixture
def window(windows):
    return windows(CAWindow())


def test_the_window_opens_offline_with_sensible_buttons(window):
    assert window.state_badge.text() == "Offline"
    assert window.start_button.isEnabled() and not window.stop_button.isEnabled()
    assert not window.export_button.isEnabled() and not window.copy_button.isEnabled()
    assert [
        card.value_label.text()
        for card in (window.issued_card, window.enrolled_card, window.rejected_card)
    ] == ["0", "0", "0"]
    assert window.host_edit.text() == LOOPBACK_HOST
    assert window.minimumWidth() < window.width()  # resizable


@pytest.mark.parametrize(
    "subject, fingerprint, message",
    [
        ("", FINGERPRINT, "Subject ID"),
        ("bad id", FINGERPRINT, "Subject ID"),
        ("client-a", "abc", "64 hexadecimal"),
        ("client-a", "zz" * 32, "64 hexadecimal"),
    ],
)
def test_enrollment_input_is_checked(window, subject, fingerprint, message):
    enroll(window, subject, fingerprint)

    assert message in window.enroll_notice.text()
    assert window.enrolled_table.rowCount() == 0


def test_a_client_is_enrolled_and_removed(window):
    enroll(window, "client-a", ":".join(["AB"] * 32))  # pasted with colons and capitals

    assert window.enrolled_table.rowCount() == 1
    assert window.enrolled_table.item(0, 1).text() == FINGERPRINT
    assert window.enrolled_card.value_label.text() == "1"
    assert "Enrollment approved for client-a" in window.log.toPlainText()
    enroll(window, "client-a", FINGERPRINT)
    assert "already enrolled" in window.enroll_notice.text()

    window.enrolled_table.selectRow(0)
    click(window.remove_button)

    assert window.enrolled_table.rowCount() == 0
    assert window.enrolled_card.value_label.text() == "0"


def test_the_server_starts_and_stops_and_the_enrollment_is_locked_meanwhile(
    window, wait_for, free_port
):
    enroll(window, "client-a", FINGERPRINT)
    port = free_port()

    start_ca(window, port, wait_for)

    assert window.status_label.text() == "Online"
    assert f"{LOOPBACK_HOST}:{port}" in window.address_label.text()
    assert not window.start_button.isEnabled() and window.stop_button.isEnabled()
    assert not window.port_spin.isEnabled() and not window.add_button.isEnabled()
    assert not window.remove_button.isEnabled()
    assert "locked" in window.lock_label.text()
    assert window.export_button.isEnabled()
    assert window.certificate_info.text_of("Issuer") == "Network Project CA"
    assert window.certificate_info.text_of("Public key algorithm") == "RSA-2048"
    Connection.connect(LOOPBACK_HOST, port, timeout=2.0).close()  # really listening

    click(window.stop_button)
    wait_for(lambda: window.state_badge.text() == "Offline", "the server to stop")

    assert window.add_button.isEnabled() and window.start_button.isEnabled()
    assert "new CA key" in window.server_notice.text()
    assert not window.export_button.isEnabled()  # the CA key is gone
    with pytest.raises(NetworkError):
        Connection.connect(LOOPBACK_HOST, port, timeout=1.0)
    log = window.log.toPlainText()
    assert "Server started" in log and "Server stopped" in log


def test_a_server_that_cannot_start_shows_an_error(window, wait_for):
    with socket.socket() as occupied:
        occupied.bind((LOOPBACK_HOST, 0))
        occupied.listen()
        window.port_spin.setValue(occupied.getsockname()[1])
        click(window.start_button)
        wait_for(lambda: window.state_badge.text() == "Error", "the error")

    assert "did not start" in window.server_notice.text()
    assert window.start_button.isEnabled()  # the user can fix the port and try again
    assert "Error:" in window.log.toPlainText()


def test_the_counters_and_tables_follow_the_real_requests(
    window, wait_for, free_port, tmp_path, monkeypatch
):
    port = free_port()
    client = Client(ClientSettings(ROLE_A, "client-a", "client-b", ca_port=port))
    stranger = Client(ClientSettings(ROLE_A, "client-a", "client-b", ca_port=port))
    enroll(window, "client-a", client.fingerprint)
    start_ca(window, port, wait_for)
    pem = tmp_path / "ca.pem"
    export_ca_certificate(window, pem, monkeypatch)
    ca_fingerprint = window._service.ca_fingerprint
    for each in (client, stranger):
        each.settings = ClientSettings(
            ROLE_A,
            "client-a",
            "client-b",
            ca_port=port,
            ca_certificate_path=pem,
            ca_fingerprint=ca_fingerprint,
        )

    client.obtain_certificate()
    with pytest.raises(EnrollmentError):
        stranger.obtain_certificate()  # the same ID, another key: not what was enrolled
    wait_for(lambda: window.rejected_card.value_label.text() == "1", "the rejection")

    assert window.issued_card.value_label.text() == "1"
    assert window.issued_table.item(0, 0).text() == "client-a"
    assert window.issued_table.item(0, 2).text() == client.fingerprint
    assert window.issued_table.item(0, 5).text() == "Valid"
    log = window.log.toPlainText()
    for line in (
        "Certificate request received",
        "Certificate issued to client-a",
        "Certificate request rejected (REFUSED)",
        "Connection closed",
    ):
        assert line in log, line
    assert "Traceback" not in log
    assert hex_values(all_texts(window)) <= {client.fingerprint, ca_fingerprint}


def test_only_the_public_certificate_is_exported_or_copied(
    window, wait_for, free_port, tmp_path, monkeypatch
):
    start_ca(window, free_port(), wait_for)
    path = tmp_path / "ca.pem"

    export_ca_certificate(window, path, monkeypatch)
    click(window.copy_button)

    assert path.read_bytes() == certificate_to_pem(window._service.ca_certificate)
    assert b"PRIVATE" not in path.read_bytes()
    assert QApplication.clipboard().text() == window._service.ca_fingerprint
    assert "copied" in window.certificate_notice.text()


def test_closing_the_window_stops_the_server(window, wait_for, free_port):
    port = free_port()
    start_ca(window, port, wait_for)

    window.close()

    with pytest.raises(NetworkError):
        Connection.connect(LOOPBACK_HOST, port, timeout=1.0)
    assert not window._tasks.busy


def test_one_key_cannot_stand_for_two_identities(window):
    enroll(window, "client-a", FINGERPRINT)

    enroll(window, "client-b", FINGERPRINT)

    assert "same public key fingerprint as client-a" in window.enroll_notice.text()
    assert window.enrolled_table.rowCount() == 1


def test_the_zero_placeholder_cannot_be_enrolled(window):
    enroll(window, "client-a", "0" * 64)

    assert "all-zero placeholder" in window.enroll_notice.text()
    assert window.enrolled_table.rowCount() == 0
