import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from core.crypto.constants import RSA_KEY_SIZE_BYTES
from core.crypto.exceptions import InvalidInputError, InvalidKeyError
from core.crypto.signatures import sign_message, verify_signature

MESSAGE = b"certificate bytes"
EXPECTED_SALT_LENGTH = 32


def pss(salt_length):
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=salt_length)


def test_valid_signature_is_accepted(private_key, public_key):
    signature = sign_message(private_key, MESSAGE)

    assert len(signature) == RSA_KEY_SIZE_BYTES
    assert verify_signature(public_key, MESSAGE, signature) is True


def test_empty_message_can_be_signed(private_key, public_key):
    signature = sign_message(private_key, b"")

    assert verify_signature(public_key, b"", signature) is True


def test_signatures_are_randomized_but_both_verify(private_key, public_key):
    first = sign_message(private_key, MESSAGE)
    second = sign_message(private_key, MESSAGE)

    assert first != second
    assert verify_signature(public_key, MESSAGE, first)
    assert verify_signature(public_key, MESSAGE, second)


def test_modified_message_is_rejected(private_key, public_key):
    signature = sign_message(private_key, MESSAGE)

    assert verify_signature(public_key, MESSAGE + b"!", signature) is False


def test_modified_signature_is_rejected(private_key, public_key):
    signature = bytearray(sign_message(private_key, MESSAGE))
    signature[-1] ^= 0x01

    assert verify_signature(public_key, MESSAGE, bytes(signature)) is False


def test_wrong_public_key_is_rejected(private_key, other_public_key):
    signature = sign_message(private_key, MESSAGE)

    assert verify_signature(other_public_key, MESSAGE, signature) is False


@pytest.mark.parametrize(
    "length",
    [0, RSA_KEY_SIZE_BYTES - 1, RSA_KEY_SIZE_BYTES, RSA_KEY_SIZE_BYTES + 1],
)
def test_arbitrary_bytes_are_not_a_valid_signature(public_key, length):
    assert verify_signature(public_key, MESSAGE, bytes(length)) is False


def test_signature_uses_the_documented_pss_parameters(private_key, public_key):
    signature = sign_message(private_key, MESSAGE)

    public_key.verify(signature, MESSAGE, pss(EXPECTED_SALT_LENGTH), hashes.SHA256())


def test_signature_with_another_salt_length_is_rejected(private_key, public_key):
    signature = private_key.sign(MESSAGE, pss(0), hashes.SHA256())

    assert verify_signature(public_key, MESSAGE, signature) is False


def test_wrong_argument_types_are_rejected(private_key, public_key):
    signature = sign_message(private_key, MESSAGE)

    with pytest.raises(InvalidInputError):
        sign_message(private_key, "text")
    with pytest.raises(InvalidInputError):
        verify_signature(public_key, "text", signature)
    with pytest.raises(InvalidInputError):
        verify_signature(public_key, MESSAGE, "text")
    with pytest.raises(InvalidKeyError):
        sign_message(public_key, MESSAGE)
    with pytest.raises(InvalidKeyError):
        verify_signature(private_key, MESSAGE, signature)
