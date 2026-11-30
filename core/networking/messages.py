"""JSON messages: {"version": 1, "type": "PING", "payload": {}}.

Everything that arrives from the network is untrusted, so decoding is strict.
"""

import base64
import binascii
import json
import math
import re
from dataclasses import dataclass

from core.networking.constants import (
    MAX_MESSAGE_TYPE_LENGTH,
    MAX_PAYLOAD_SIZE_BYTES,
    PROTOCOL_VERSION,
)
from core.networking.exceptions import MessageFormatError

MESSAGE_FIELDS = frozenset({"version", "type", "payload"})
MESSAGE_TYPE_PATTERN = re.compile(rf"[A-Z][A-Z0-9_]{{0,{MAX_MESSAGE_TYPE_LENGTH - 1}}}")


@dataclass(frozen=True)
class Message:
    type: str
    payload: dict[str, object]


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _reject_constant(name: str) -> object:
    raise ValueError(f"{name} is not allowed")


def _parse_finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("number is too large")
    return value


def _require_message_type(message_type: object) -> None:
    if not isinstance(message_type, str) or not MESSAGE_TYPE_PATTERN.fullmatch(message_type):
        raise MessageFormatError("message type must be 1 to 64 characters of A-Z, 0-9 and _")


def encode_message(message_type: str, payload: dict[str, object] | None = None) -> bytes:
    _require_message_type(message_type)
    payload = {} if payload is None else payload
    if not isinstance(payload, dict):
        raise MessageFormatError("payload must be an object")
    document = {"version": PROTOCOL_VERSION, "type": message_type, "payload": payload}
    try:
        data = json.dumps(
            document, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        ).encode("utf-8")
    except (TypeError, ValueError, RecursionError):
        raise MessageFormatError("payload cannot be encoded as JSON") from None
    if len(data) > MAX_PAYLOAD_SIZE_BYTES:
        raise MessageFormatError("message is larger than the maximum size")
    return data


def decode_message(data: bytes) -> Message:
    if not isinstance(data, bytes) or not 1 <= len(data) <= MAX_PAYLOAD_SIZE_BYTES:
        raise MessageFormatError("message has an invalid size")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise MessageFormatError("message is not valid UTF-8") from None
    try:
        document = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_constant,
            parse_float=_parse_finite_float,
        )
    except (ValueError, RecursionError):
        raise MessageFormatError("message is not valid JSON") from None
    if not isinstance(document, dict) or set(document) != MESSAGE_FIELDS:
        raise MessageFormatError("message must be an object with version, type and payload")
    version = document["version"]
    if type(version) is not int or version != PROTOCOL_VERSION:
        raise MessageFormatError("unsupported protocol version")
    _require_message_type(document["type"])
    if not isinstance(document["payload"], dict):
        raise MessageFormatError("payload must be an object")
    return Message(type=document["type"], payload=document["payload"])


def b64_encode(data: bytes) -> str:
    """Encode bytes for a JSON string. Base64 is an encoding, not encryption."""
    if not isinstance(data, bytes):
        raise MessageFormatError("data must be bytes")
    return base64.b64encode(data).decode("ascii")


def b64_decode(text: str) -> bytes:
    """Decode strict Base64: only the standard alphabet, correct padding, canonical form."""
    if not isinstance(text, str):
        raise MessageFormatError("Base64 value must be a string")
    try:
        data = base64.b64decode(text.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error):
        raise MessageFormatError("invalid Base64") from None
    if base64.b64encode(data).decode("ascii") != text:
        raise MessageFormatError("Base64 is not in canonical form")
    return data
