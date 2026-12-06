"""Headless GUI tests: Qt runs on its `offscreen` platform, the backend runs for real."""

import os
import socket
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QT_LOGGING_RULES", "qt.qpa.fonts=false")

import pytest  # noqa: E402
from gui_lab import (  # noqa: E402
    ca_fingerprint,
    enroll,
    export_ca_certificate,
    generate_keys,
    request_certificate,
    start_ca,
    trust_ca,
)

from core.networking.constants import LOOPBACK_HOST  # noqa: E402
from ui.certificate_authority.main_window import CAWindow  # noqa: E402
from ui.client.main_window import ClientWindow  # noqa: E402
from ui.common import theme  # noqa: E402

WAIT_SECONDS = 15.0


@pytest.fixture(scope="session")
def qapp():
    return theme.create_application([])


@pytest.fixture
def windows(qapp):
    """Show windows and close all of them at the end (which stops servers and workers)."""
    opened = []

    def show(window):
        window.show()
        opened.append(window)
        return window

    yield show
    for window in reversed(opened):
        window.close()
        window.deleteLater()
    qapp.processEvents()


@pytest.fixture
def wait_for(qapp):
    """Keep the Qt event loop running until `condition()` is true (the GUI is never blocked)."""

    def wait(condition, what="the condition", timeout=WAIT_SECONDS):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            qapp.processEvents()
            if condition():
                return
            time.sleep(0.01)
        pytest.fail(f"timed out waiting for {what}")

    return wait


@pytest.fixture
def free_port():
    def pick():
        with socket.socket() as probe:
            probe.bind((LOOPBACK_HOST, 0))
            return probe.getsockname()[1]

    return pick


@pytest.fixture
def world(windows, wait_for, free_port, tmp_path, monkeypatch):
    """Three windows after setup: keys, enrollment, running CA, trust and both certificates."""
    ca = windows(CAWindow())
    a = windows(ClientWindow("client_a"))
    b = windows(ClientWindow("client_b"))
    fingerprint_a = generate_keys(a, wait_for)
    fingerprint_b = generate_keys(b, wait_for)
    enroll(ca, "client-a", fingerprint_a)
    enroll(ca, "client-b", fingerprint_b)
    ca_port = free_port()
    start_ca(ca, ca_port, wait_for)
    pem = tmp_path / "ca.pem"
    export_ca_certificate(ca, pem, monkeypatch)
    for client in (a, b):
        trust_ca(client, pem, ca_fingerprint(ca), ca_port, wait_for, monkeypatch)
        assert client.trust_badge.text() == "Verified"
        request_certificate(client, wait_for)
    return {
        "ca": ca,
        "a": a,
        "b": b,
        "fingerprints": {fingerprint_a, fingerprint_b},
        "ca_port": ca_port,
        "pem": pem,
    }
