import pytest

from core.crypto.aes import aes_gcm_decrypt, aes_gcm_encrypt
from core.crypto.constants import AES_GCM_NONCE_SIZE_BYTES, AES_GCM_TAG_SIZE_BYTES
from core.crypto.exceptions import DecryptionError, InvalidInputError, InvalidKeyError
from core.crypto.randomness import generate_symmetric_key

AAD = b"protocol-3|message-2"


@pytest.fixture
def key():
    return generate_symmetric_key()


@pytest.mark.parametrize(
    "plaintext",
    [b"", b"hello", "şğüıöçİ 你好 🔐".encode(), bytes(range(256))],
    ids=["empty", "ascii", "unicode", "binary"],
)
def test_encryption_round_trip(key, plaintext):
    assert aes_gcm_decrypt(key, aes_gcm_encrypt(key, plaintext)) == plaintext


def test_known_answer_vector_from_the_gcm_specification(monkeypatch):
    # Test case 14 of the GCM specification: zero key, zero nonce, 16 zero bytes of plaintext.
    monkeypatch.setattr("core.crypto.aes.random_bytes", lambda length: bytes(length))
    ciphertext = bytes.fromhex("cea7403d4d606b6e074ec5d3baf39d18")
    tag = bytes.fromhex("d0d1c8a799996bf0265b98b5d48ab919")

    assert aes_gcm_encrypt(bytes(32), bytes(16)) == bytes(12) + ciphertext + tag


def test_output_is_nonce_then_ciphertext_then_tag(key):
    encrypted = aes_gcm_encrypt(key, b"12345")

    assert len(encrypted) == AES_GCM_NONCE_SIZE_BYTES + 5 + AES_GCM_TAG_SIZE_BYTES


def test_every_encryption_uses_a_new_nonce(key):
    first = aes_gcm_encrypt(key, b"same message")
    second = aes_gcm_encrypt(key, b"same message")

    assert first[:AES_GCM_NONCE_SIZE_BYTES] != second[:AES_GCM_NONCE_SIZE_BYTES]
    assert first != second


def test_wrong_key_is_rejected(key):
    encrypted = aes_gcm_encrypt(key, b"secret")

    with pytest.raises(DecryptionError):
        aes_gcm_decrypt(generate_symmetric_key(), encrypted)


@pytest.mark.parametrize(
    "index",
    [0, AES_GCM_NONCE_SIZE_BYTES, -1],
    ids=["nonce", "ciphertext", "tag"],
)
def test_modified_nonce_ciphertext_or_tag_is_rejected(key, index):
    encrypted = bytearray(aes_gcm_encrypt(key, b"secret message"))
    encrypted[index] ^= 0x01

    with pytest.raises(DecryptionError):
        aes_gcm_decrypt(key, bytes(encrypted))


def test_associated_data_must_match(key):
    encrypted = aes_gcm_encrypt(key, b"secret", AAD)

    assert aes_gcm_decrypt(key, encrypted, AAD) == b"secret"
    with pytest.raises(DecryptionError):
        aes_gcm_decrypt(key, encrypted, b"protocol-3|message-3")
    with pytest.raises(DecryptionError):
        aes_gcm_decrypt(key, encrypted)


@pytest.mark.parametrize(
    "size", [0, AES_GCM_NONCE_SIZE_BYTES, AES_GCM_NONCE_SIZE_BYTES + AES_GCM_TAG_SIZE_BYTES - 1]
)
def test_data_shorter_than_nonce_and_tag_is_rejected(key, size):
    with pytest.raises(DecryptionError):
        aes_gcm_decrypt(key, bytes(size))


def test_failure_message_does_not_say_why(key):
    encrypted = bytearray(aes_gcm_encrypt(key, b"secret"))
    encrypted[-1] ^= 0x01

    with pytest.raises(DecryptionError) as error:
        aes_gcm_decrypt(key, bytes(encrypted))

    assert str(error.value) == "decryption failed"


@pytest.mark.parametrize("bad_key", [b"", bytes(16), bytes(31), bytes(33), "k" * 32, bytearray(32)])
def test_key_must_be_exactly_32_bytes(bad_key):
    with pytest.raises(InvalidKeyError):
        aes_gcm_encrypt(bad_key, b"data")
    with pytest.raises(InvalidKeyError):
        aes_gcm_decrypt(bad_key, bytes(40))


def test_arguments_must_be_bytes(key):
    encrypted = aes_gcm_encrypt(key, b"data")

    with pytest.raises(InvalidInputError):
        aes_gcm_encrypt(key, "text")
    with pytest.raises(InvalidInputError):
        aes_gcm_encrypt(key, b"data", "aad")
    with pytest.raises(InvalidInputError):
        aes_gcm_decrypt(key, "text")
    with pytest.raises(InvalidInputError):
        aes_gcm_decrypt(key, encrypted, "aad")
