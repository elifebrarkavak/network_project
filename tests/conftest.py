from pathlib import Path

import pytest

from core.crypto.hashing import public_key_fingerprint
from core.crypto.rsa import generate_rsa_private_key


@pytest.fixture(scope="session")
def project_root() -> Path:
    return Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def client_a_key():
    return generate_rsa_private_key()


@pytest.fixture(scope="session")
def client_b_key():
    return generate_rsa_private_key()


@pytest.fixture(scope="session")
def outsider_key():
    return generate_rsa_private_key()


@pytest.fixture(scope="session")
def enrolled_clients(client_a_key, client_b_key):
    return {
        "client-a": public_key_fingerprint(client_a_key.public_key()),
        "client-b": public_key_fingerprint(client_b_key.public_key()),
    }
