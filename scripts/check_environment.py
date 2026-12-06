"""Read-only environment check for the BIM 437 network security term project.

Every check prints PASS, WARNING or FAIL. The script changes no settings,
installs nothing and connects to no external host. The exit code is 1 when at
least one check is FAIL, otherwise 0.
"""

# Lazy annotations let an old Python reach the version check and report FAIL
# instead of stopping on the annotation syntax.
from __future__ import annotations

import importlib
import importlib.metadata
import platform
import shutil
import socket
import stat
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum, auto
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]

MIN_PYTHON = (3, 11)
PREFERRED_PYTHON = (3, 12)
SUPPORTED_SYSTEMS = {"Darwin": "macOS", "Windows": "Windows"}
INTEL_ARCHITECTURES = {"x86_64", "amd64"}
KNOWN_ARCHITECTURES = INTEL_ARCHITECTURES | {"arm64", "aarch64"}
LOOPBACK_HOST = "127.0.0.1"
EPHEMERAL_PORT = 0
SOCKET_TIMEOUT_SECONDS = 5
COMMAND_TIMEOUT_SECONDS = 15
SYSCTL_PATH = "/usr/sbin/sysctl"

REQUIRED_DIRECTORIES = (
    "apps",
    "apps/certificate_authority",
    "apps/client_a",
    "apps/client_b",
    "core",
    "core/crypto",
    "core/certificates",
    "core/networking",
    "core/protocols",
    "ui",
    "ui/common",
    "ui/certificate_authority",
    "ui/client",
    "config",
    "scripts",
    "tests",
    "tests/unit",
    "tests/integration",
    "docs",
    "docs/stages",
)

REQUIRED_FILES = (
    ".env.example",
    ".gitignore",
    "README.md",
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "config/settings.example.toml",
    "docs/PROJECT_REQUIREMENTS.md",
    "docs/ARCHITECTURE.md",
    "docs/DEVELOPMENT_ROADMAP.md",
    "docs/PROTOCOL_SPECIFICATION.md",
    "docs/SECURITY_REQUIREMENTS.md",
    "docs/OPEN_QUESTIONS.md",
    "docs/stages/STAGE_01_REPORT.md",
)


class Status(Enum):
    PASS = auto()
    WARNING = auto()
    FAIL = auto()


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: Status
    detail: str


def check_python_version(version: tuple[int, int, int] | None = None) -> CheckResult:
    current = version or sys.version_info[:3]
    text = ".".join(str(part) for part in current)
    minimum = ".".join(str(part) for part in MIN_PYTHON)
    preferred = ".".join(str(part) for part in PREFERRED_PYTHON)
    if current[:2] < MIN_PYTHON:
        return CheckResult("Python version", Status.FAIL, f"{text} is older than {minimum}")
    if current[:2] < PREFERRED_PYTHON:
        return CheckResult(
            "Python version", Status.WARNING, f"{text} is supported, {preferred} is preferred"
        )
    return CheckResult("Python version", Status.PASS, text)


def check_operating_system(system: str | None = None) -> CheckResult:
    system = system or platform.system()
    if system in SUPPORTED_SYSTEMS:
        version = platform.mac_ver()[0] if system == "Darwin" else platform.release()
        return CheckResult(
            "Operating system", Status.PASS, f"{SUPPORTED_SYSTEMS[system]} {version}"
        )
    return CheckResult(
        "Operating system", Status.WARNING, f"{system} is not a planned target (macOS, Windows)"
    )


def is_apple_silicon_hardware() -> bool:
    if sys.platform != "darwin":
        return False
    try:
        completed = subprocess.run(
            [SYSCTL_PATH, "-n", "hw.optional.arm64"],
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.stdout.strip() == "1"


def check_cpu_architecture(
    machine: str | None = None, apple_silicon_hardware: bool | None = None
) -> CheckResult:
    machine = (machine or platform.machine()).lower()
    if machine not in KNOWN_ARCHITECTURES:
        return CheckResult(
            "CPU architecture", Status.WARNING, f"unrecognised architecture {machine}"
        )
    if apple_silicon_hardware is None:
        apple_silicon_hardware = is_apple_silicon_hardware()
    if apple_silicon_hardware and machine in INTEL_ARCHITECTURES:
        return CheckResult(
            "CPU architecture",
            Status.WARNING,
            f"Apple Silicon computer, but Python runs as {machine} (Rosetta); use an arm64 Python",
        )
    return CheckResult("CPU architecture", Status.PASS, machine)


def check_virtual_environment(
    prefix: str | None = None, base_prefix: str | None = None
) -> CheckResult:
    prefix = prefix or sys.prefix
    base_prefix = base_prefix or sys.base_prefix
    if prefix == base_prefix:
        return CheckResult(
            "Virtual environment",
            Status.WARNING,
            "not running inside a virtual environment; activate .venv first",
        )
    return CheckResult("Virtual environment", Status.PASS, prefix)


def check_python_package(
    name: str, distribution: str, module: str, *, required: bool
) -> CheckResult:
    missing_status = Status.FAIL if required else Status.WARNING
    try:
        importlib.import_module(module)
    except ImportError as error:
        return CheckResult(name, missing_status, f"cannot import {module}: {error}")
    try:
        version = importlib.metadata.version(distribution)
    except importlib.metadata.PackageNotFoundError:
        version = "unknown version"
    return CheckResult(name, Status.PASS, f"{version}, {module} imported")


def check_qt_plugins(system: str | None = None, plugins: Path | None = None) -> CheckResult:
    """On macOS, Qt cannot start when its plugin files are marked as hidden (read-only check)."""
    name = "Qt plugins"
    if (system or platform.system()) != "Darwin":
        return CheckResult(name, Status.PASS, "no macOS hidden-file problem on this system")
    try:
        if plugins is None:
            from PySide6.QtCore import QLibraryInfo

            plugins = Path(QLibraryInfo.path(QLibraryInfo.LibraryPath.PluginsPath))
        hidden = [
            path
            for path in plugins.rglob("*")
            if path.is_file() and path.stat().st_flags & stat.UF_HIDDEN
        ]
    except (ImportError, OSError) as error:
        return CheckResult(name, Status.WARNING, f"cannot check the Qt plugin files: {error}")
    if hidden:
        return CheckResult(
            name,
            Status.FAIL,
            f"macOS marked {len(hidden)} files as hidden, so the GUI cannot start "
            f"(iCloud does this inside dot-folders such as .venv). "
            f"Fix: chflags -R nohidden {plugins}; keep the environment in .venv.nosync",
        )
    return CheckResult(name, Status.PASS, "plugin files are visible")


def check_ruff() -> CheckResult:
    try:
        completed = subprocess.run(
            [sys.executable, "-m", "ruff", "--version"],
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return CheckResult("Ruff", Status.WARNING, f"cannot run ruff: {error}")
    if completed.returncode != 0:
        return CheckResult(
            "Ruff", Status.WARNING, "not available; install requirements-dev.txt in .venv"
        )
    return CheckResult("Ruff", Status.PASS, completed.stdout.strip())


def check_tcp_sockets() -> CheckResult:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind((LOOPBACK_HOST, EPHEMERAL_PORT))
            listener.listen(1)
            port = listener.getsockname()[1]
            with socket.create_connection((LOOPBACK_HOST, port), timeout=SOCKET_TIMEOUT_SECONDS):
                pass
    except OSError as error:
        return CheckResult("TCP sockets", Status.FAIL, f"loopback test failed: {error}")
    return CheckResult("TCP sockets", Status.PASS, "loopback listen and connect worked")


def check_git() -> CheckResult:
    git = shutil.which("git")
    if git is None:
        return CheckResult("Git", Status.WARNING, "git was not found on PATH")
    try:
        completed = subprocess.run(
            [git, "--version"],
            capture_output=True,
            text=True,
            timeout=COMMAND_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return CheckResult("Git", Status.WARNING, f"cannot run git: {error}")
    if completed.returncode != 0:
        return CheckResult("Git", Status.WARNING, "git --version failed")
    return CheckResult("Git", Status.PASS, completed.stdout.strip())


def check_required_paths(
    name: str, root: Path, relative_paths: Iterable[str], *, directories: bool
) -> CheckResult:
    exists = Path.is_dir if directories else Path.is_file
    paths = list(relative_paths)
    missing = [path for path in paths if not exists(root / path)]
    if missing:
        return CheckResult(name, Status.FAIL, "missing: " + ", ".join(missing))
    return CheckResult(name, Status.PASS, f"all {len(paths)} present")


def run_checks(root: Path = PROJECT_ROOT) -> list[CheckResult]:
    return [
        check_python_version(),
        check_operating_system(),
        check_cpu_architecture(),
        check_virtual_environment(),
        check_python_package("PySide6", "PySide6", "PySide6.QtCore", required=True),
        check_python_package(
            "cryptography",
            "cryptography",
            "cryptography.hazmat.primitives.asymmetric.rsa",
            required=True,
        ),
        check_python_package("pytest", "pytest", "pytest", required=False),
        check_qt_plugins(),
        check_ruff(),
        check_tcp_sockets(),
        check_git(),
        check_required_paths("Project directories", root, REQUIRED_DIRECTORIES, directories=True),
        check_required_paths("Project files", root, REQUIRED_FILES, directories=False),
    ]


def format_result(result: CheckResult) -> str:
    return f"[{result.status.name:<7}] {result.name}: {result.detail}"


def exit_code(results: Iterable[CheckResult]) -> int:
    return 1 if any(result.status is Status.FAIL for result in results) else 0


def main() -> int:
    results = run_checks()
    for result in results:
        print(format_result(result))
    counts = {status: sum(r.status is status for r in results) for status in Status}
    print(
        f"\nSummary: {counts[Status.PASS]} PASS, "
        f"{counts[Status.WARNING]} WARNING, {counts[Status.FAIL]} FAIL"
    )
    return exit_code(results)


if __name__ == "__main__":
    sys.exit(main())
