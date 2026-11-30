import pytest

from core.crypto.constants import PROTOCOL_NONCE_SIZE_BYTES, SYMMETRIC_KEY_SIZE_BYTES
from core.crypto.exceptions import InvalidInputError
from core.crypto.randomness import generate_nonce, generate_symmetric_key, random_bytes


@pytest.mark.parametrize("length", [1, 12, 32, 100])
def test_random_bytes_has_the_requested_length(length):
    value = random_bytes(length)

    assert isinstance(value, bytes)
    assert len(value) == length


@pytest.mark.parametrize("length", [0, -1, 1.5, "32", None, True])
def test_random_bytes_rejects_invalid_lengths(length):
    with pytest.raises(InvalidInputError):
        random_bytes(length)


def test_random_bytes_comes_from_the_secrets_module(monkeypatch):
    monkeypatch.setattr("core.crypto.randomness.secrets.token_bytes", lambda size: b"\x07" * size)

    assert random_bytes(5) == b"\x07" * 5


def test_nonce_and_key_have_the_decided_sizes():
    assert len(generate_nonce()) == PROTOCOL_NONCE_SIZE_BYTES == 32
    assert len(generate_symmetric_key()) == SYMMETRIC_KEY_SIZE_BYTES == 32


def test_consecutive_values_differ():
    # A sanity check against a constant result. It is not evidence of randomness quality.
    assert generate_nonce() != generate_nonce()
    assert generate_symmetric_key() != generate_symmetric_key()
