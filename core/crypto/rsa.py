from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import (
    RSAPrivateKey,
    RSAPublicKey,
    generate_private_key,
)

from core.crypto.constants import (
    RSA_KEY_SIZE_BITS,
    RSA_OAEP_MAX_PLAINTEXT_BYTES,
    RSA_PUBLIC_EXPONENT,
)
from core.crypto.exceptions import DecryptionError, InvalidInputError, InvalidKeyError
from core.crypto.validation import require_bytes, require_rsa_private_key, require_rsa_public_key

_OAEP_PADDING = padding.OAEP(
    mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None
)


def generate_rsa_private_key() -> RSAPrivateKey:
    return generate_private_key(public_exponent=RSA_PUBLIC_EXPONENT, key_size=RSA_KEY_SIZE_BITS)


def get_public_key(private_key: RSAPrivateKey) -> RSAPublicKey:
    require_rsa_private_key(private_key)
    return private_key.public_key()


def rsa_encrypt(public_key: RSAPublicKey, plaintext: bytes) -> bytes:
    """Encrypt with RSA-OAEP (SHA-256, MGF1-SHA256). Longer data is rejected, never split."""
    require_rsa_public_key(public_key)
    require_bytes(plaintext, "plaintext")
    if len(plaintext) > RSA_OAEP_MAX_PLAINTEXT_BYTES:
        raise InvalidInputError(
            f"plaintext is {len(plaintext)} bytes, the RSA-OAEP limit is "
            f"{RSA_OAEP_MAX_PLAINTEXT_BYTES} bytes"
        )
    return public_key.encrypt(plaintext, _OAEP_PADDING)


def rsa_decrypt(private_key: RSAPrivateKey, ciphertext: bytes) -> bytes:
    require_rsa_private_key(private_key)
    require_bytes(ciphertext, "ciphertext")
    try:
        return private_key.decrypt(ciphertext, _OAEP_PADDING)
    except ValueError:
        raise DecryptionError from None


def public_key_to_pem(public_key: RSAPublicKey) -> bytes:
    require_rsa_public_key(public_key)
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def public_key_from_pem(pem: bytes) -> RSAPublicKey:
    require_bytes(pem, "pem")
    try:
        public_key = serialization.load_pem_public_key(pem)
    except (ValueError, UnsupportedAlgorithm):
        raise InvalidKeyError("invalid public key PEM") from None
    require_rsa_public_key(public_key)
    return public_key
