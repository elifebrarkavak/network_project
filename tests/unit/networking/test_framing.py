import pytest

from core.networking.constants import MAX_PAYLOAD_SIZE_BYTES, RECV_CHUNK_SIZE_BYTES
from core.networking.exceptions import ConnectionClosedError, FramingError, NetworkTimeoutError
from core.networking.framing import (
    decode_frame,
    encode_frame,
    payload_length,
    receive_frame,
    recv_exact,
    send_frame,
)


def header(length):
    return length.to_bytes(4, "big")


def test_frame_is_a_4_byte_big_endian_length_then_the_payload():
    frame = encode_frame(b"abc")

    assert frame == b"\x00\x00\x00\x03abc"
    assert decode_frame(frame) == b"abc"


@pytest.mark.parametrize("size", [1, MAX_PAYLOAD_SIZE_BYTES])
def test_minimum_and_maximum_payload_round_trip(size):
    payload = b"x" * size

    assert decode_frame(encode_frame(payload)) == payload


@pytest.mark.parametrize(
    "payload", [b"", bytes(MAX_PAYLOAD_SIZE_BYTES + 1), "text", bytearray(b"a")]
)
def test_invalid_payloads_are_not_encoded(payload):
    with pytest.raises(FramingError):
        encode_frame(payload)


@pytest.mark.parametrize(
    "frame",
    [
        b"",
        b"\x00\x00\x00",
        header(0),
        header(5) + b"abc",
        header(3) + b"abcd",
        header(MAX_PAYLOAD_SIZE_BYTES + 1),
    ],
    ids=[
        "empty",
        "short-header",
        "zero-length",
        "payload-too-short",
        "payload-too-long",
        "oversize",
    ],
)
def test_decode_frame_rejects_inconsistent_frames(frame):
    with pytest.raises(FramingError):
        decode_frame(frame)


def test_header_length_limits():
    assert payload_length(header(MAX_PAYLOAD_SIZE_BYTES)) == MAX_PAYLOAD_SIZE_BYTES
    for length in (0, MAX_PAYLOAD_SIZE_BYTES + 1, 2**32 - 1):
        with pytest.raises(FramingError):
            payload_length(header(length))


def test_receive_frame_returns_the_payload(scripted_socket):
    assert receive_frame(scripted_socket([encode_frame(b"hello")])) == b"hello"


def test_receive_frame_handles_one_byte_at_a_time(scripted_socket):
    frame = encode_frame(b"hello world")

    assert receive_frame(scripted_socket([bytes([byte]) for byte in frame])) == b"hello world"


def test_receive_frame_handles_a_frame_split_into_parts(scripted_socket):
    frame = encode_frame(b"hello world")

    assert receive_frame(scripted_socket([frame[:2], frame[2:6], frame[6:]])) == b"hello world"


def test_two_frames_in_one_chunk_are_read_one_after_another(scripted_socket):
    sock = scripted_socket([encode_frame(b"one") + encode_frame(b"two")])

    assert receive_frame(sock) == b"one"
    assert receive_frame(sock) == b"two"


def test_large_payload_is_read_in_bounded_chunks(scripted_socket):
    payload = b"x" * MAX_PAYLOAD_SIZE_BYTES
    sock = scripted_socket([encode_frame(payload)])

    assert receive_frame(sock) == payload
    assert max(sock.requested) <= RECV_CHUNK_SIZE_BYTES


@pytest.mark.parametrize("length", [0, MAX_PAYLOAD_SIZE_BYTES + 1, 2**32 - 1])
def test_invalid_length_is_rejected_before_the_payload_is_read(scripted_socket, length):
    sock = scripted_socket([header(length) + b"x" * 10])

    with pytest.raises(FramingError):
        receive_frame(sock)
    assert sock.requested == [4]


@pytest.mark.parametrize(
    "chunks",
    [[], [b"\x00\x00"], [header(10) + b"abc"]],
    ids=["nothing", "partial-header", "partial-payload"],
)
def test_connection_closed_in_the_middle_of_a_frame(scripted_socket, chunks):
    with pytest.raises(ConnectionClosedError):
        receive_frame(scripted_socket(chunks))


@pytest.mark.parametrize("chunks", [[], [header(10) + b"abc"]], ids=["in-header", "in-payload"])
def test_receive_timeout_is_reported(scripted_socket, chunks):
    with pytest.raises(NetworkTimeoutError):
        receive_frame(scripted_socket(chunks, error=TimeoutError()))


def test_connection_reset_is_reported_as_closed(scripted_socket):
    with pytest.raises(ConnectionClosedError):
        receive_frame(scripted_socket(error=ConnectionResetError()))


def test_recv_exact_of_zero_bytes_reads_nothing(scripted_socket):
    sock = scripted_socket([b"abc"])

    assert recv_exact(sock, 0) == b""
    assert sock.requested == []


def test_send_frame_sends_the_whole_frame(scripted_socket):
    sock = scripted_socket()

    send_frame(sock, b"hello")

    assert sock.sent == encode_frame(b"hello")


def test_send_failures_are_reported(scripted_socket):
    with pytest.raises(NetworkTimeoutError):
        send_frame(scripted_socket(send_error=TimeoutError()), b"x")
    with pytest.raises(ConnectionClosedError):
        send_frame(scripted_socket(send_error=BrokenPipeError()), b"x")


def test_oversized_payload_is_not_sent(scripted_socket):
    sock = scripted_socket()

    with pytest.raises(FramingError):
        send_frame(sock, bytes(MAX_PAYLOAD_SIZE_BYTES + 1))
    assert sock.sent == b""
