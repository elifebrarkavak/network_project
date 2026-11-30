import hashlib
import hmac

from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from core.crypto.validation import require_bytes, require_rsa_public_key


def sha256_digest(data: bytes) -> bytes:
    require_bytes(data, "data")
    return hashlib.sha256(data).digest()


def sha256_hex(data: bytes) -> str:
    return sha256_digest(data).hex()


def public_key_fingerprint(public_key: RSAPublicKey) -> str:
    """Return SHA-256 over the DER SubjectPublicKeyInfo encoding, as lowercase hexadecimal."""
    require_rsa_public_key(public_key)
    der = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return sha256_hex(der)


def constant_time_equal(first: bytes, second: bytes) -> bool:
    require_bytes(first, "first")
    require_bytes(second, "second")
    return hmac.compare_digest(first, second)
