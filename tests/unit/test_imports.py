import importlib
from pathlib import Path

import pytest

PROJECT_PACKAGES = [
    "apps",
    "apps.certificate_authority",
    "apps.client_a",
    "apps.client_b",
    "core",
    "core.crypto",
    "core.certificates",
    "core.networking",
    "core.protocols",
    "ui",
    "ui.common",
    "ui.certificate_authority",
    "ui.client",
]


@pytest.mark.parametrize("package_name", PROJECT_PACKAGES)
def test_project_package_is_a_regular_importable_package(package_name):
    package = importlib.import_module(package_name)

    assert package.__file__ is not None, f"{package_name} has no __init__.py"


def test_cryptography_library_is_not_shadowed_by_a_project_package(project_root):
    library = importlib.import_module("cryptography")
    library_path = Path(library.__file__).resolve()

    assert project_root / "core" not in library_path.parents
    assert library.__name__ == "cryptography"
