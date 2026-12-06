"""The `--gui` option of the three programs. The terminal programs must not need Qt."""

import os
import stat
import subprocess
import sys
import time

import pytest
from PySide6.QtWidgets import QApplication

from apps.certificate_authority.__main__ import main as main_ca
from apps.client_a.__main__ import main as main_a
from apps.client_b.__main__ import main as main_b

SMOKE_SECONDS = 3.0


@pytest.fixture
def opened_windows(monkeypatch, qapp):
    """Replace the event loop by a function that records the visible windows and closes them."""
    titles = []

    def fake_exec(*_):
        for widget in QApplication.topLevelWidgets():
            if widget.isVisible():
                titles.append(widget.windowTitle())
                widget.close()
        return 0

    monkeypatch.setattr(QApplication, "exec", staticmethod(fake_exec))
    return titles


@pytest.mark.parametrize(
    "main, title",
    [
        (main_ca, "Certificate Authority"),
        (main_a, "Client A — Initiator"),
        (main_b, "Client B — Responder"),
    ],
)
def test_the_gui_option_opens_the_window_without_a_settings_file(
    main, title, opened_windows, tmp_path
):
    code = main(["--gui", "--config", str(tmp_path / "missing.toml")])

    assert code == 0
    assert len(opened_windows) == 1 and title in opened_windows[0]


def test_the_settings_file_is_only_a_start_for_the_ca_window(opened_windows, tmp_path, monkeypatch):
    import ui.certificate_authority.main_window as module

    created = []
    original = module.CAWindow

    class Recording(original):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created.append(self)

    monkeypatch.setattr(module, "CAWindow", Recording)
    config = tmp_path / "settings.toml"
    fingerprint = "ab" * 32
    config.write_text(
        f'[certificate_authority]\nport = 9555\n[enrolled_clients]\nclient-a = "{fingerprint}"\n',
        encoding="utf-8",
    )

    assert main_ca(["--gui", "--config", str(config)]) == 0

    window = created[0]
    assert window.port_spin.value() == 9555
    assert window._service.enrolled == {"client-a": fingerprint}


def test_a_broken_settings_file_is_reported_in_the_window(opened_windows, tmp_path, monkeypatch):
    import ui.client.main_window as module

    created = []
    original = module.ClientWindow

    class Recording(original):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            created.append(self)

    monkeypatch.setattr(module, "ClientWindow", Recording)
    config = tmp_path / "settings.toml"
    config.write_text("this is not toml [", encoding="utf-8")

    assert main_a(["--gui", "--config", str(config)]) == 0

    assert "settings file was ignored" in created[0].log.toPlainText()
    assert created[0].subject_edit.text() == "client-a"  # the defaults are used


def test_the_three_programs_start_as_real_gui_processes(project_root):
    environment = {"QT_QPA_PLATFORM": "offscreen", "QT_LOGGING_RULES": "qt.qpa.fonts=false"}
    modules = ["apps.certificate_authority", "apps.client_a", "apps.client_b"]
    processes = [
        subprocess.Popen(
            [sys.executable, "-m", module, "--gui"],
            cwd=project_root,
            env={**os.environ, **environment},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        for module in modules
    ]
    try:
        time.sleep(SMOKE_SECONDS)
        still_running = [process.poll() is None for process in processes]
    finally:
        for process in processes:
            process.terminate()
    errors = [process.communicate(timeout=20)[1] for process in processes]

    assert still_running == [True, True, True]
    assert all("Traceback" not in error for error in errors), errors


def test_the_terminal_programs_do_not_load_qt(project_root):
    code = (
        "import sys, apps.client_common.runner, apps.certificate_authority.__main__;"
        "assert not any(name.startswith('PySide6') for name in sys.modules)"
    )

    result = subprocess.run(
        [sys.executable, "-c", code], cwd=project_root, capture_output=True, text=True
    )

    assert result.returncode == 0, result.stderr


@pytest.mark.skipif(sys.platform != "darwin", reason="the hidden flag exists only on macOS")
def test_the_gui_refuses_to_start_when_macos_hid_the_qt_plugins_and_changes_nothing(tmp_path, qapp):
    from ui.common import theme

    plugin = tmp_path / "platforms" / "libqexample.dylib"
    plugin.parent.mkdir()
    plugin.write_bytes(b"x")
    theme.require_visible_qt_plugins(tmp_path)  # visible: no error

    os.chflags(plugin, os.stat(plugin).st_flags | stat.UF_HIDDEN)
    with pytest.raises(theme.QtEnvironmentError, match="chflags -R nohidden"):
        theme.require_visible_qt_plugins(tmp_path)

    assert os.stat(plugin).st_flags & stat.UF_HIDDEN  # nothing was changed
