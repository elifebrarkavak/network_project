import re
import shutil
import subprocess

import pytest

GIT = shutil.which("git")

pytestmark = pytest.mark.skipif(GIT is None, reason="git is not available")

PRIVATE_KEY_MARKER = re.compile(r"-----BEGIN [A-Z ]*PRIVATE" r" KEY-----")
MAX_SCANNED_FILE_BYTES = 1_000_000

MUST_BE_IGNORED = [
    ".env",
    ".venv",  # a real folder or a symlink to .venv.nosync
    ".venv.nosync/bin/python",
    "config/settings.toml",
    "runtime/client_a/anything.bin",
    "keys/client_a.bin",
    "client_a.key",
    "client_a_private.pem",
    "ca_private.der",
    "store.p12",
    "id_rsa",
    "master_key.bin",
    "session_key.json",
    "debug.log",
]

MUST_NOT_BE_IGNORED = [
    ".env.example",
    "config/settings.example.toml",
    "core/protocols/master_key.py",
    "core/protocols/session_key.py",
    "tests/unit/test_master_key_protocol.py",
    "docs/session_key_notes.md",
    "ca_public.pem",
    "ca_certificate.crt",
]


def git(project_root, *arguments):
    return subprocess.run(
        [GIT, *arguments], cwd=project_root, capture_output=True, text=True, check=False
    )


def is_ignored(project_root, path):
    return git(project_root, "check-ignore", "-q", "--no-index", path).returncode == 0


@pytest.fixture(scope="module")
def git_checkout(project_root):
    if not (project_root / ".git").exists():
        pytest.skip("not a git checkout")


@pytest.mark.parametrize("path", MUST_BE_IGNORED)
def test_sensitive_path_is_ignored_by_git(git_checkout, project_root, path):
    assert is_ignored(project_root, path)


@pytest.mark.parametrize("path", MUST_NOT_BE_IGNORED)
def test_source_and_public_path_is_not_ignored_by_git(git_checkout, project_root, path):
    assert not is_ignored(project_root, path)


def test_no_private_key_material_in_files_git_would_commit(git_checkout, project_root):
    listing = git(project_root, "ls-files", "--cached", "--others", "--exclude-standard", "-z")
    assert listing.returncode == 0, listing.stderr

    offenders = []
    for relative in filter(None, listing.stdout.split("\0")):
        path = project_root / relative
        if not path.is_file() or path.stat().st_size > MAX_SCANNED_FILE_BYTES:
            continue
        if PRIVATE_KEY_MARKER.search(path.read_text(encoding="utf-8", errors="ignore")):
            offenders.append(relative)

    assert not offenders, f"private key material found in: {offenders}"
