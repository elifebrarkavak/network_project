import pytest

from core.crypto.exceptions import InvalidInputError
from core.crypto.kdf import hkdf_sha256


def test_hkdf_sha256_matches_the_rfc_5869_test_case_1():
    secret = bytes.fromhex("0b" * 22)
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")

    key = hkdf_sha256(secret, salt, info, length=42)

    assert key.hex() == (
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    )


def test_the_purpose_gives_unrelated_keys_of_32_bytes_by_default():
    first = hkdf_sha256(b"secret", b"salt", b"purpose one")
    second = hkdf_sha256(b"secret", b"salt", b"purpose two")

    assert len(first) == len(second) == 32
    assert first != second
    assert first == hkdf_sha256(b"secret", b"salt", b"purpose one")


@pytest.mark.parametrize(
    "arguments",
    [
        ("text", b"", b""),
        (b"", b"", b""),
        (b"secret", "salt", b""),
        (b"secret", b"", 5),
        (b"secret", b"", b"", 0),
        (b"secret", b"", b"", 255 * 32 + 1),
        (b"secret", b"", b"", True),
    ],
)
def test_invalid_input_is_rejected(arguments):
    with pytest.raises(InvalidInputError):
        hkdf_sha256(*arguments)
