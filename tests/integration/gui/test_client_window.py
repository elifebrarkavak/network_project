"""The client window: input checks, button states, key and trust handling, error display."""

import pytest
from gui_lab import (
    all_texts,
    click,
    generate_keys,
    hex_values,
    request_certificate,
    stage_status,
    trust_ca,
)
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox

from apps.certificate_authority.service import CAService
from apps.certificate_authority.settings import CASettings
from apps.client_common.events import Stage
from apps.client_common.settings import ROLE_A, ROLE_B
from core.certificates.serialization import certificate_to_pem
from ui.client.main_window import ClientWindow, host_problem

ROLES = [ROLE_A, ROLE_B]


@pytest.fixture
def running_ca(free_port, tmp_path):
    """A real CA (no window) that the test enrolls clients with. Yields (service, port, pem)."""
    service, port = CAService(), free_port()
    service.start(CASettings(port=port))
    pem = tmp_path / "ca.pem"
    pem.write_bytes(certificate_to_pem(service.ca_certificate))
    yield service, port, pem
    service.stop()


@pytest.mark.parametrize("role", ROLES)
def test_the_window_opens_and_only_the_first_step_is_possible(windows, role):
    window = windows(ClientWindow(role))

    assert ("Initiator" if role == ROLE_A else "Responder") in window.windowTitle()
    assert window.generate_button.isEnabled()
    assert not window.copy_button.isEnabled()
    assert not window.verify_button.isEnabled() and not window.request_button.isEnabled()
    peer_buttons = (
        [window.establish_button]
        if role == ROLE_A
        else [window.listen_button, window.stop_listen_button]
    )
    assert not any(button.isEnabled() for button in peer_buttons)
    assert [window.stages.status_of(stage) for stage in Stage] == ["Pending"] * len(Stage)
    assert window.fingerprint_edit.isReadOnly()
    assert window.fingerprint_edit.text() == ""


def test_the_key_is_made_once_and_replaced_only_after_a_confirmation(
    windows, wait_for, monkeypatch
):
    window = windows(ClientWindow(ROLE_A))
    first = generate_keys(window, wait_for)
    assert len(first) == 64 and window.generate_button.text() == "Regenerate Keys"
    assert stage_status(window, Stage.KEY_GENERATION) == "Completed"
    assert window.verify_button.isEnabled() and window.copy_button.isEnabled()
    click(window.copy_button)
    assert QApplication.clipboard().text() == first

    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.No)
    click(window.generate_button)  # the user says no
    assert window.fingerprint_edit.text() == first

    monkeypatch.setattr(QMessageBox, "question", lambda *a, **k: QMessageBox.StandardButton.Yes)
    window.own_certificate_info.set_values({"Subject ID": "old"})
    window._ca_trusted = True
    click(window.generate_button)
    wait_for(lambda: window.fingerprint_edit.text() not in ("", first), "the new key")

    assert window.own_certificate_info.text_of("Subject ID") == "—"  # old certificate is gone
    assert not window._ca_trusted
    assert [stage_status(window, s) for s in list(Stage)[1:]] == ["Pending"] * (len(Stage) - 1)


def test_an_invalid_subject_id_does_not_create_a_key(windows):
    window = windows(ClientWindow(ROLE_A))
    window.subject_edit.setText("not valid!")

    click(window.generate_button)

    assert "Subject ID" in window.identity_notice.text()
    assert window.fingerprint_edit.text() == "" and not window._tasks.busy


def test_the_ca_fingerprint_is_never_taken_from_the_file(
    windows, wait_for, running_ca, monkeypatch
):
    _, port, pem = running_ca
    window = windows(ClientWindow(ROLE_A))
    generate_keys(window, wait_for)
    monkeypatch.setattr(
        QFileDialog, "getOpenFileName", staticmethod(lambda *a, **k: (str(pem), ""))
    )

    click(window.browse_button)

    assert window.ca_file_edit.text() == str(pem)
    assert window.ca_fingerprint_edit.text() == ""  # the user has to enter it
    click(window.verify_button)
    assert "fingerprint" in window.trust_notice.text()
    assert window.trust_badge.text() == "Not verified" and not window.request_button.isEnabled()


def test_a_wrong_ca_fingerprint_blocks_everything_after_it(
    windows, wait_for, running_ca, monkeypatch
):
    _, port, pem = running_ca
    window = windows(ClientWindow(ROLE_A))
    generate_keys(window, wait_for)

    trust_ca(window, pem, "cd" * 32, port, wait_for, monkeypatch)

    assert window.trust_badge.text() == "Verification failed"
    assert stage_status(window, Stage.CA_TRUST) == "Failed"
    assert "does not match" in window.trust_notice.text()
    assert not window.request_button.isEnabled()
    window.request_button.click()  # a disabled button does nothing
    assert stage_status(window, Stage.CERTIFICATE_REQUEST) == "Pending"


def test_trust_is_withdrawn_when_the_entered_fingerprint_changes(
    windows, wait_for, running_ca, monkeypatch
):
    service, port, pem = running_ca
    window = windows(ClientWindow(ROLE_A))
    generate_keys(window, wait_for)
    trust_ca(window, pem, service.ca_fingerprint, port, wait_for, monkeypatch)
    assert window.trust_badge.text() == "Verified" and window.request_button.isEnabled()

    window.ca_fingerprint_edit.setText("ef" * 32)

    assert window.trust_badge.text() == "Not verified"
    assert not window.request_button.isEnabled()


def test_a_certificate_is_requested_and_shown(windows, wait_for, running_ca, monkeypatch):
    service, port, pem = running_ca
    window = windows(ClientWindow(ROLE_A))
    fingerprint = generate_keys(window, wait_for)
    service.stop()  # the enrollment can only change while the CA is stopped
    service.add_client("client-a", fingerprint)
    service.start(CASettings(port=port))  # a new CA key: the new certificate file is trusted
    pem.write_bytes(certificate_to_pem(service.ca_certificate))

    trust_ca(window, pem, service.ca_fingerprint, port, wait_for, monkeypatch)
    request_certificate(window, wait_for)

    assert stage_status(window, Stage.CERTIFICATE_REQUEST) == "Completed"
    assert window.own_certificate_info.text_of("Subject ID") == "client-a"
    assert window.own_certificate_info.text_of("Issuer") == "Network Project CA"
    assert hex_values(all_texts(window)) <= {fingerprint, service.ca_fingerprint}
    assert window.establish_button.isEnabled()  # the next step is open now


def test_a_refused_certificate_request_is_shown_as_failed(
    windows, wait_for, running_ca, monkeypatch
):
    service, port, pem = running_ca  # nobody is enrolled
    window = windows(ClientWindow(ROLE_A))
    generate_keys(window, wait_for)
    trust_ca(window, pem, service.ca_fingerprint, port, wait_for, monkeypatch)

    request_certificate(window, wait_for)

    assert stage_status(window, Stage.CERTIFICATE_REQUEST) == "Failed"
    assert "not allowed" in window.trust_notice.text()
    assert not window.establish_button.isEnabled()
    assert window.own_certificate_info.text_of("Subject ID") == "—"


@pytest.mark.parametrize(
    "host, connecting, problem",
    [
        ("0.0.0.0", True, "listening address"),  # noqa: S104
        ("", True, "Enter a host"),
        ("  ", False, "Enter a host"),
        ("0.0.0.0", False, None),  # noqa: S104
        ("127.0.0.1", True, None),
        ("::", True, "listening address"),
        ("example.org", True, None),
    ],
)
def test_host_addresses_are_checked(host, connecting, problem):
    result = host_problem(host, connecting=connecting)

    assert (problem in result) if problem else result is None
