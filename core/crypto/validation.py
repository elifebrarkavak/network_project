from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

from core.crypto.constants import RSA_KEY_SIZE_BITS, RSA_PUBLIC_EXPONENT
from core.crypto.exceptions import InvalidInputError, InvalidKeyError


def require_bytes(value: object, name: str) -> None:
    if not isinstance(value, bytes):
        raise InvalidInputError(f"{name} must be bytes")


def _require_project_parameters(key_size: int, public_exponent: int) -> None:
    if key_size != RSA_KEY_SIZE_BITS or public_exponent != RSA_PUBLIC_EXPONENT:
        raise InvalidKeyError(
            f"RSA key must have {RSA_KEY_SIZE_BITS} bits and public exponent {RSA_PUBLIC_EXPONENT}"
        )


def require_rsa_public_key(key: object) -> None:
    if not isinstance(key, RSAPublicKey):
        raise InvalidKeyError("expected an RSA public key")
    _require_project_parameters(key.key_size, key.public_numbers().e)


def require_rsa_private_key(key: object) -> None:
    if not isinstance(key, RSAPrivateKey):
        raise InvalidKeyError("expected an RSA private key")
    _require_project_parameters(key.key_size, key.public_key().public_numbers().e)
