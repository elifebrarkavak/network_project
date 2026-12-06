"""Deterministic byte encoding for data that is signed or authenticated (context, AAD)."""

from core.crypto.exceptions import InvalidInputError

FIELD_LENGTH_BYTES = 2
MAX_FIELD_SIZE_BYTES = 2**16 - 1


def encode_fields(*fields: bytes) -> bytes:
    """Concatenate fields, each with a 2-byte big-endian length in front.

    The number and the order of the fields are fixed by the caller, so no two different lists of
    fields give the same bytes.
    """
    encoded = bytearray()
    for field in fields:
        if not isinstance(field, bytes) or len(field) > MAX_FIELD_SIZE_BYTES:
            raise InvalidInputError("a field must be bytes of at most 65535 bytes")
        encoded += len(field).to_bytes(FIELD_LENGTH_BYTES, "big") + field
    return bytes(encoded)
