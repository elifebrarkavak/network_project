"""Length-prefixed framing: 4-byte big-endian payload length, then the payload.

TCP is a byte stream, so one recv call can return part of a frame or several frames.
These functions read exactly the bytes a frame needs.
"""

import socket

from core.networking.constants import (
    FRAME_HEADER_SIZE_BYTES,
    MAX_PAYLOAD_SIZE_BYTES,
    RECV_CHUNK_SIZE_BYTES,
)
from core.networking.exceptions import ConnectionClosedError, FramingError, NetworkTimeoutError

BYTE_ORDER = "big"


def payload_length(header: bytes) -> int:
    """Return the payload length of a header. Invalid lengths are rejected before any read."""
    if len(header) != FRAME_HEADER_SIZE_BYTES:
        raise FramingError("frame header must be 4 bytes")
    length = int.from_bytes(header, BYTE_ORDER)
    if not 1 <= length <= MAX_PAYLOAD_SIZE_BYTES:
        raise FramingError(f"payload length {length} is not between 1 and {MAX_PAYLOAD_SIZE_BYTES}")
    return length


def encode_frame(payload: bytes) -> bytes:
    if not isinstance(payload, bytes):
        raise FramingError("payload must be bytes")
    if not 1 <= len(payload) <= MAX_PAYLOAD_SIZE_BYTES:
        raise FramingError(
            f"payload is {len(payload)} bytes, it must be between 1 and {MAX_PAYLOAD_SIZE_BYTES}"
        )
    return len(payload).to_bytes(FRAME_HEADER_SIZE_BYTES, BYTE_ORDER) + payload


def decode_frame(frame: bytes) -> bytes:
    """Return the payload of one complete frame."""
    length = payload_length(frame[:FRAME_HEADER_SIZE_BYTES])
    payload = frame[FRAME_HEADER_SIZE_BYTES:]
    if len(payload) != length:
        raise FramingError("frame length does not match its header")
    return payload


def recv_exact(sock: socket.socket, size: int) -> bytes:
    received = bytearray()
    while len(received) < size:
        try:
            chunk = sock.recv(min(size - len(received), RECV_CHUNK_SIZE_BYTES))
        except TimeoutError:
            raise NetworkTimeoutError("timed out while receiving") from None
        except OSError:
            raise ConnectionClosedError("connection lost while receiving") from None
        if not chunk:
            raise ConnectionClosedError("connection closed by the peer")
        received += chunk
    return bytes(received)


def send_frame(sock: socket.socket, payload: bytes) -> None:
    frame = encode_frame(payload)
    try:
        sock.sendall(frame)
    except TimeoutError:
        raise NetworkTimeoutError("timed out while sending") from None
    except OSError:
        raise ConnectionClosedError("connection lost while sending") from None


def receive_frame(sock: socket.socket) -> bytes:
    length = payload_length(recv_exact(sock, FRAME_HEADER_SIZE_BYTES))
    return recv_exact(sock, length)
