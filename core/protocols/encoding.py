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


def decode_fields(data: bytes, count: int) -> list[bytes]:
    """Inverse of encode_fields for exactly `count` fields. Missing or extra bytes are an error."""
    if not isinstance(data, bytes):
        raise InvalidInputError("data must be bytes")
    fields: list[bytes] = []
    offset = 0
    for _ in range(count):
        start = offset + FIELD_LENGTH_BYTES
        if start > len(data):
            raise InvalidInputError("the encoded fields are truncated")
        end = start + int.from_bytes(data[offset:start], "big")
        if end > len(data):
            raise InvalidInputError("the encoded fields are truncated")
        fields.append(data[start:end])
        offset = end
    if offset != len(data):
        raise InvalidInputError("the encoded fields have extra bytes")
    return fields
