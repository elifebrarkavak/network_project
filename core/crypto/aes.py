from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.crypto.constants import (
    AES_GCM_NONCE_SIZE_BYTES,
    AES_GCM_TAG_SIZE_BYTES,
    SYMMETRIC_KEY_SIZE_BYTES,
)
from core.crypto.exceptions import DecryptionError, InvalidKeyError
from core.crypto.randomness import random_bytes
from core.crypto.validation import require_bytes

_MIN_ENCRYPTED_SIZE_BYTES = AES_GCM_NONCE_SIZE_BYTES + AES_GCM_TAG_SIZE_BYTES


def _require_key(key: object) -> None:
    if not isinstance(key, bytes) or len(key) != SYMMETRIC_KEY_SIZE_BYTES:
        raise InvalidKeyError(f"AES key must be {SYMMETRIC_KEY_SIZE_BYTES} bytes")


def aes_gcm_encrypt(key: bytes, plaintext: bytes, associated_data: bytes = b"") -> bytes:
    """Encrypt with AES-256-GCM and return nonce (12 bytes) + ciphertext + tag (16 bytes).

    A new random nonce is used for every call. Random nonces are not guaranteed to be
    unique, which is acceptable for the small number of messages of this project.
    """
    _require_key(key)
    require_bytes(plaintext, "plaintext")
    require_bytes(associated_data, "associated_data")
    nonce = random_bytes(AES_GCM_NONCE_SIZE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, associated_data)


def aes_gcm_decrypt(key: bytes, encrypted: bytes, associated_data: bytes = b"") -> bytes:
    """Decrypt the output of aes_gcm_encrypt. No plaintext is returned unless the tag is valid."""
    _require_key(key)
    require_bytes(encrypted, "encrypted")
    require_bytes(associated_data, "associated_data")
    if len(encrypted) < _MIN_ENCRYPTED_SIZE_BYTES:
        raise DecryptionError
    nonce = encrypted[:AES_GCM_NONCE_SIZE_BYTES]
    ciphertext_and_tag = encrypted[AES_GCM_NONCE_SIZE_BYTES:]
    try:
        return AESGCM(key).decrypt(nonce, ciphertext_and_tag, associated_data)
    except InvalidTag:
        raise DecryptionError from None
