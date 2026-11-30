import pytest

from core.crypto.rsa import generate_rsa_private_key, get_public_key


@pytest.fixture(scope="session")
def private_key():
    return generate_rsa_private_key()


@pytest.fixture(scope="session")
def public_key(private_key):
    return get_public_key(private_key)


@pytest.fixture(scope="session")
def other_private_key():
    return generate_rsa_private_key()


@pytest.fixture(scope="session")
def other_public_key(other_private_key):
    return get_public_key(other_private_key)
