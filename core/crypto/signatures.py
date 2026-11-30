from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from core.crypto.constants import PSS_SALT_LENGTH_BYTES, RSA_KEY_SIZE_BYTES
from core.crypto.validation import require_bytes, require_rsa_private_key, require_rsa_public_key

_PSS_PADDING = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=PSS_SALT_LENGTH_BYTES)


def sign_message(private_key: RSAPrivateKey, message: bytes) -> bytes:
    """Sign with RSA-PSS (SHA-256, MGF1-SHA256, salt length 32). The signature is randomized."""
    require_rsa_private_key(private_key)
    require_bytes(message, "message")
    return private_key.sign(message, _PSS_PADDING, hashes.SHA256())


def verify_signature(public_key: RSAPublicKey, message: bytes, signature: bytes) -> bool:
    """Return True only for a valid signature made with the same PSS parameters."""
    require_rsa_public_key(public_key)
    require_bytes(message, "message")
    require_bytes(signature, "signature")
    if len(signature) != RSA_KEY_SIZE_BYTES:
        return False
    try:
        public_key.verify(signature, message, _PSS_PADDING, hashes.SHA256())
    except InvalidSignature:
        return False
    return True
