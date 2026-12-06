"""Headless GUI tests: Qt runs on its `offscreen` platform, the backend runs for real."""

import os
import socket
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QT_LOGGING_RULES", "qt.qpa.fonts=false")

import pytest  # noqa: E402

from core.networking.constants import LOOPBACK_HOST  # noqa: E402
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
