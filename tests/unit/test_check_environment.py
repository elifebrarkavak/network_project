import os
import stat
import subprocess
import sys

import check_environment as env
import pytest
from check_environment import CheckResult, Status


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ((3, 10, 14), Status.FAIL),
        ((3, 11, 17), Status.WARNING),
        ((3, 12, 0), Status.PASS),
        ((3, 13, 2), Status.PASS),
    ],
)
def test_python_version_thresholds(version, expected):
    assert env.check_python_version(version).status is expected


@pytest.mark.parametrize(
    ("system", "expected"),
    [("Darwin", Status.PASS), ("Windows", Status.PASS), ("Linux", Status.WARNING)],
)
def test_operating_system_support(system, expected):
    assert env.check_operating_system(system).status is expected


@pytest.mark.parametrize(
    ("machine", "apple_silicon", "expected"),
    [
        ("arm64", True, Status.PASS),
        ("x86_64", False, Status.PASS),
        ("AMD64", False, Status.PASS),
        ("x86_64", True, Status.WARNING),
        ("sparc64", False, Status.WARNING),
    ],
)
def test_cpu_architecture_detects_rosetta_and_unknown_machines(machine, apple_silicon, expected):
    assert env.check_cpu_architecture(machine, apple_silicon).status is expected


def test_virtual_environment_is_detected_from_prefixes():
    inside = env.check_virtual_environment("/project/.venv", "/usr/local")
    outside = env.check_virtual_environment("/usr/local", "/usr/local")

    assert inside.status is Status.PASS
    assert outside.status is Status.WARNING


def test_missing_package_fails_when_required_and_warns_when_optional():
    required = env.check_python_package("x", "x", "module_that_does_not_exist", required=True)
    optional = env.check_python_package("x", "x", "module_that_does_not_exist", required=False)

    assert required.status is Status.FAIL
    assert optional.status is Status.WARNING


def test_installed_package_passes_and_reports_its_version():
    result = env.check_python_package("pytest", "pytest", "pytest", required=True)

    assert result.status is Status.PASS
    assert pytest.__version__ in result.detail


def test_required_paths_report_what_is_missing(tmp_path):
    (tmp_path / "present").mkdir()
    (tmp_path / "file.txt").write_text("data")

    found = env.check_required_paths("dirs", tmp_path, ["present"], directories=True)
    missing = env.check_required_paths("dirs", tmp_path, ["present", "absent"], directories=True)
    wrong_kind = env.check_required_paths("dirs", tmp_path, ["file.txt"], directories=True)

    assert found.status is Status.PASS
    assert missing.status is Status.FAIL
    assert "absent" in missing.detail
    assert wrong_kind.status is Status.FAIL


def test_tcp_check_passes_on_loopback():
    assert env.check_tcp_sockets().status is Status.PASS


def test_tcp_check_fails_when_sockets_cannot_be_created(monkeypatch):
    def refuse(*args, **kwargs):
        raise OSError("sockets disabled")

    monkeypatch.setattr(env.socket, "socket", refuse)

    result = env.check_tcp_sockets()

    assert result.status is Status.FAIL
    assert "sockets disabled" in result.detail


def test_exit_code_is_non_zero_only_when_a_check_fails():
    passed = CheckResult("a", Status.PASS, "")
    warned = CheckResult("b", Status.WARNING, "")
    failed = CheckResult("c", Status.FAIL, "")

    assert env.exit_code([passed, warned]) == 0
    assert env.exit_code([passed, warned, failed]) == 1


def test_main_prints_every_result_and_returns_failure_code(monkeypatch, capsys):
    results = [
        CheckResult("Sample", Status.FAIL, "broken"),
        CheckResult("Other", Status.PASS, "ok"),
    ]
    monkeypatch.setattr(env, "run_checks", lambda: results)

    code = env.main()
    output = capsys.readouterr().out

    assert code == 1
    assert "[FAIL   ] Sample: broken" in output
    assert "[PASS   ] Other: ok" in output
    assert "1 PASS, 0 WARNING, 1 FAIL" in output


def test_script_runs_cleanly_in_the_real_project(project_root):
    completed = subprocess.run(
        [sys.executable, str(project_root / "scripts" / "check_environment.py")],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )

    assert completed.returncode == 0, completed.stdout + completed.stderr
    assert "[FAIL" not in completed.stdout
    assert "Summary:" in completed.stdout


def test_qt_plugins_need_no_check_outside_macos():
    assert env.check_qt_plugins("Windows").status is env.Status.PASS


@pytest.mark.skipif(sys.platform != "darwin", reason="the hidden flag exists only on macOS")
def test_hidden_qt_plugin_files_are_reported_but_not_changed(tmp_path):
    plugin = tmp_path / "platforms" / "libqexample.dylib"
    plugin.parent.mkdir()
    plugin.write_bytes(b"x")
    assert env.check_qt_plugins("Darwin", tmp_path).status is env.Status.PASS

    os.chflags(plugin, os.stat(plugin).st_flags | stat.UF_HIDDEN)
    result = env.check_qt_plugins("Darwin", tmp_path)

    assert result.status is env.Status.FAIL
    assert "chflags -R nohidden" in result.detail
    assert os.stat(plugin).st_flags & stat.UF_HIDDEN  # the check changes nothing
