from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from core.crypto.constants import SHA256_DIGEST_SIZE_BYTES, SYMMETRIC_KEY_SIZE_BYTES
from core.crypto.exceptions import InvalidInputError
from core.crypto.validation import require_bytes

MAX_HKDF_OUTPUT_BYTES = 255 * SHA256_DIGEST_SIZE_BYTES  # RFC 5869


def hkdf_sha256(
    secret: bytes, salt: bytes, info: bytes, length: int = SYMMETRIC_KEY_SIZE_BYTES
) -> bytes:
    """Derive a key with HKDF-SHA256 (RFC 5869). `info` names the purpose, so that different
    purposes give unrelated keys from the same secret."""
    for value, name in ((secret, "secret"), (salt, "salt"), (info, "info")):
        require_bytes(value, name)
    if not secret:
        raise InvalidInputError("secret must not be empty")
    if type(length) is not int or not 1 <= length <= MAX_HKDF_OUTPUT_BYTES:
        raise InvalidInputError(f"length must be from 1 to {MAX_HKDF_OUTPUT_BYTES}")
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(secret)
