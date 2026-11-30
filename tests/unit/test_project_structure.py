import pytest

EXPECTED_DIRECTORIES = [
    "apps/certificate_authority",
    "apps/client_a",
    "apps/client_b",
    "core/cryptography",
    "core/certificates",
    "core/networking",
    "core/protocols",
    "ui/common",
    "ui/certificate_authority",
    "ui/client",
    "config",
    "scripts",
    "tests/unit",
    "tests/integration",
    "docs/stages",
]

EXPECTED_FILES = [
    ".env.example",
    ".gitignore",
    "README.md",
    "pyproject.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "config/settings.example.toml",
    "scripts/check_environment.py",
    "docs/PROJECT_REQUIREMENTS.md",
    "docs/ARCHITECTURE.md",
    "docs/DEVELOPMENT_ROADMAP.md",
    "docs/PROTOCOL_SPECIFICATION.md",
    "docs/SECURITY_REQUIREMENTS.md",
    "docs/OPEN_QUESTIONS.md",
    "docs/stages/STAGE_01_REPORT.md",
]

SOURCE_ROOTS = ["apps", "core", "ui"]


def test_expected_directories_exist(project_root):
    missing = [path for path in EXPECTED_DIRECTORIES if not (project_root / path).is_dir()]

    assert not missing, f"missing directories: {missing}"


def test_expected_files_exist_and_are_not_empty(project_root):
    problems = [
        path
        for path in EXPECTED_FILES
        if not (project_root / path).is_file() or (project_root / path).stat().st_size == 0
    ]

    assert not problems, f"missing or empty files: {problems}"


@pytest.mark.parametrize("source_root", SOURCE_ROOTS)
def test_every_source_directory_is_a_python_package(project_root, source_root):
    directories = [project_root / source_root]
    directories += [
        path
        for path in (project_root / source_root).rglob("*")
        if path.is_dir() and path.name != "__pycache__"
    ]

    without_init = [
        str(path.relative_to(project_root))
        for path in directories
        if not (path / "__init__.py").is_file()
    ]

    assert not without_init, f"directories without __init__.py: {without_init}"
