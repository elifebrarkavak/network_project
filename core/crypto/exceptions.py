class CryptoError(Exception):
    """Base class of every error raised by core.crypto."""


class InvalidKeyError(CryptoError):
    """A key has the wrong type, size or format."""


class InvalidInputError(CryptoError):
    """An argument has the wrong type or length."""


class DecryptionError(CryptoError):
    """Decryption or authentication of data from another party failed.

    The message is always the same, so it does not tell an attacker why.
    """

    def __init__(self) -> None:
        super().__init__("decryption failed")
