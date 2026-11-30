import json

import pytest

from core.networking.constants import MAX_PAYLOAD_SIZE_BYTES
from core.networking.exceptions import MessageFormatError
from core.networking.messages import (
    Message,
    b64_decode,
    b64_encode,
    decode_message,
    encode_message,
)


def document(**changes):
    fields = {"version": 1, "type": "PING", "payload": {}}
    fields.update(changes)
    return json.dumps(
        {key: value for key, value in fields.items() if value != "<missing>"}
    ).encode()


def test_message_round_trip():
    message = decode_message(encode_message("PING", {"number": 1, "items": [1, 2]}))

    assert message == Message(type="PING", payload={"number": 1, "items": [1, 2]})


def test_wire_format_is_the_documented_json():
    assert json.loads(encode_message("PING", {"n": 1})) == {
        "version": 1,
        "type": "PING",
        "payload": {"n": 1},
    }


def test_payload_defaults_to_an_empty_object():
    assert decode_message(encode_message("PING")).payload == {}


def test_unicode_text_is_kept():
    text = "şğüıöçİ 你好 🔐"
    data = encode_message("PING", {"text": text})

    assert text.encode("utf-8") in data
    assert decode_message(data).payload["text"] == text


INVALID_MESSAGES = {
    "empty": b"",
    "invalid-utf8": b"\xff\xfe\xfd",
    "invalid-json": b"{not json",
    "list": b"[]",
    "string": b'"text"',
    "null": b"null",
    "missing-version": document(version="<missing>"),
    "missing-type": document(type="<missing>"),
    "missing-payload": document(payload="<missing>"),
    "extra-field": document(extra=1),
    "version-2": document(version=2),
    "version-text": document(version="1"),
    "version-float": document(version=1.0),
    "version-bool": document(version=True),
    "type-lowercase": document(type="ping"),
    "type-empty": document(type=""),
    "type-number": document(type=5),
    "type-too-long": document(type="A" * 65),
    "payload-list": document(payload=[]),
    "payload-null": document(payload=None),
    "payload-text": document(payload="x"),
    "duplicate-key": b'{"version":1,"type":"PING","type":"PONG","payload":{}}',
    "duplicate-nested-key": b'{"version":1,"type":"PING","payload":{"a":1,"a":2}}',
    "nan": b'{"version":1,"type":"PING","payload":{"x":NaN}}',
    "infinity": b'{"version":1,"type":"PING","payload":{"x":Infinity}}',
    "minus-infinity": b'{"version":1,"type":"PING","payload":{"x":-Infinity}}',
    "huge-number": b'{"version":1,"type":"PING","payload":{"x":1e999}}',
    "deep-nesting": b'{"version":1,"type":"PING","payload":{"a":'
    + b"[" * 100000
    + b"]" * 100000
    + b"}}",
    "too-large": b" " * (MAX_PAYLOAD_SIZE_BYTES + 1),
    "not-bytes": "text",
}


@pytest.mark.parametrize("data", INVALID_MESSAGES.values(), ids=INVALID_MESSAGES.keys())
def test_invalid_messages_are_rejected(data):
    with pytest.raises(MessageFormatError):
        decode_message(data)


def test_largest_allowed_message_is_accepted():
    padding = MAX_PAYLOAD_SIZE_BYTES - len(encode_message("PING", {"p": ""}))
    data = encode_message("PING", {"p": "x" * padding})

    assert len(data) == MAX_PAYLOAD_SIZE_BYTES
    assert len(decode_message(data).payload["p"]) == padding


@pytest.mark.parametrize("message_type", ["ping", "", "PING-X", "A" * 65, 5, None])
def test_invalid_message_type_is_not_encoded(message_type):
    with pytest.raises(MessageFormatError):
        encode_message(message_type)


def test_unencodable_payloads_are_rejected():
    cycle = {}
    cycle["self"] = cycle
    bad_payloads = [[], "x", 5, {"raw": b"bytes"}, {"set": {1}}, {"nan": float("nan")}, cycle]
    for payload in bad_payloads:
        with pytest.raises(MessageFormatError):
            encode_message("PING", payload)


def test_message_larger_than_the_limit_is_not_encoded():
    with pytest.raises(MessageFormatError):
        encode_message("PING", {"data": "x" * MAX_PAYLOAD_SIZE_BYTES})


@pytest.mark.parametrize("data", [b"", b"a", b"ab", b"abc", bytes(range(256))])
def test_base64_round_trip(data):
    assert b64_decode(b64_encode(data)) == data


def test_base64_is_ascii_text():
    assert b64_encode(b"hi") == "aGk="


@pytest.mark.parametrize(
    "text",
    ["aGk", "aGk=\n", " aGk=", "aG k=", "aGk*", "-_8=", "aGl=", "QR==", "a", "aGk==", "é"],
    ids=[
        "no-padding",
        "newline",
        "leading-space",
        "inner-space",
        "bad-character",
        "url-safe-alphabet",
        "non-canonical-bits",
        "non-canonical-bits-2",
        "single-character",
        "extra-padding",
        "non-ascii",
    ],
)
def test_invalid_base64_is_rejected(text):
    with pytest.raises(MessageFormatError):
        b64_decode(text)


def test_base64_functions_check_their_argument_types():
    with pytest.raises(MessageFormatError):
        b64_decode(b"aGk=")
    with pytest.raises(MessageFormatError):
        b64_decode(5)
    with pytest.raises(MessageFormatError):
        b64_encode("text")
