import importlib.metadata
import re
import tomllib

import check_environment as env

PINNED_LINE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*==\d[\w.]*$")
RUNTIME_PACKAGES = {"pyside6", "cryptography"}
DEV_PACKAGES = {"pytest", "pytest-cov", "ruff"}
FORBIDDEN_ENV_NAME_PARTS = ("KEY", "SECRET", "PASSWORD", "TOKEN")
MIN_UNPRIVILEGED_PORT = 1024
MAX_PORT = 65535


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def read_requirement_lines(project_root, filename):
    lines = (project_root / filename).read_text(encoding="utf-8").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]


def pins(lines):
    pinned = {}
    for line in lines:
        if "==" in line:
            name, version = line.split("==")
            pinned[normalize(name)] = version
    return pinned


def test_every_requirement_is_pinned_to_an_exact_version(project_root):
    for filename in ("requirements.txt", "requirements-dev.txt"):
        lines = [
            line
            for line in read_requirement_lines(project_root, filename)
            if not line.startswith("-r ")
        ]

        unpinned = [line for line in lines if not PINNED_LINE.match(line)]

        assert lines, f"{filename} has no requirements"
        assert not unpinned, f"{filename} has unpinned lines: {unpinned}"


def test_dev_requirements_extend_runtime_requirements_without_repeating_them(project_root):
    runtime = pins(read_requirement_lines(project_root, "requirements.txt"))
    dev_lines = read_requirement_lines(project_root, "requirements-dev.txt")

    assert "-r requirements.txt" in dev_lines
    assert not set(runtime) & set(pins(dev_lines))


def test_direct_dependencies_are_listed_in_the_right_file(project_root):
    runtime = pins(read_requirement_lines(project_root, "requirements.txt"))
    dev = pins(read_requirement_lines(project_root, "requirements-dev.txt"))

    assert RUNTIME_PACKAGES <= set(runtime)
    assert DEV_PACKAGES <= set(dev)


def test_pinned_versions_match_the_installed_environment(project_root):
    mismatches = []
    for filename in ("requirements.txt", "requirements-dev.txt"):
        for name, pinned in pins(read_requirement_lines(project_root, filename)).items():
            try:
                installed = importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:
                installed = "not installed"
            if installed != pinned:
                mismatches.append(f"{name}: pinned {pinned}, installed {installed}")

    assert not mismatches, mismatches


def test_ruff_targets_the_minimum_supported_python(project_root):
    config = tomllib.loads((project_root / "pyproject.toml").read_text(encoding="utf-8"))
    major, minor = env.MIN_PYTHON

    assert config["tool"]["ruff"]["target-version"] == f"py{major}{minor}"


def test_pytest_is_configured_for_the_tests_directory_and_project_imports(project_root):
    config = tomllib.loads((project_root / "pyproject.toml").read_text(encoding="utf-8"))
    pytest_options = config["tool"]["pytest"]["ini_options"]

    assert pytest_options["testpaths"] == ["tests"]
    assert "." in pytest_options["pythonpath"]


def test_example_settings_define_distinct_valid_endpoints(project_root):
    settings = tomllib.loads(
        (project_root / "config" / "settings.example.toml").read_text(encoding="utf-8")
    )
    endpoints = [settings["certificate_authority"], settings["client_b"]]

    for endpoint in endpoints:
        assert isinstance(endpoint["host"], str)
        assert endpoint["host"]
        assert MIN_UNPRIVILEGED_PORT <= endpoint["port"] <= MAX_PORT
    assert len({endpoint["port"] for endpoint in endpoints}) == len(endpoints)


def test_env_example_has_only_project_variables_and_no_secret_names(project_root):
    lines = (project_root / ".env.example").read_text(encoding="utf-8").splitlines()
    names = [line.split("=", 1)[0] for line in lines if line.strip() and not line.startswith("#")]

    assert names
    for name in names:
        assert name.startswith("NETSEC_")
        assert not any(part in name for part in FORBIDDEN_ENV_NAME_PARTS)
