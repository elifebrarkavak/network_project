import secrets

from core.crypto.constants import PROTOCOL_NONCE_SIZE_BYTES, SYMMETRIC_KEY_SIZE_BYTES
from core.crypto.exceptions import InvalidInputError


def random_bytes(length: int) -> bytes:
    if type(length) is not int or length < 1:
        raise InvalidInputError("length must be a positive integer")
    return secrets.token_bytes(length)


def generate_nonce() -> bytes:
    """Return a protocol nonce (N1, N2). It has nothing to do with the AES-GCM nonce."""
    return random_bytes(PROTOCOL_NONCE_SIZE_BYTES)


def generate_symmetric_key() -> bytes:
    """Return a new 256-bit key for AES-256-GCM (Km, Ks)."""
    return random_bytes(SYMMETRIC_KEY_SIZE_BYTES)
