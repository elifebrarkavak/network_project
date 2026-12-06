import socket
import sys
import threading
import time

import pytest

from core.networking.connection import Connection
from core.networking.exceptions import (
    ConnectionClosedError,
    MessageFormatError,
    NetworkError,
    NetworkTimeoutError,
)
from core.networking.framing import encode_frame

TIMEOUT_SECONDS = 2.0
LONG_TIMEOUT_SECONDS = 60.0
DEADLINE_SECONDS = 0.5
TRICKLE_INTERVAL_SECONDS = 0.1
TRICKLE_PAYLOAD_BYTES = 50
UNABSORBABLE_SEND_BYTES = 64 * 1024 * 1024
BLOCKING_MESSAGE = {"data": "x" * 900_000}
MAX_SENDS_BEFORE_BLOCKING = 200


@pytest.fixture
def pair():
    left, right = socket.socketpair()
    connections = Connection(left, TIMEOUT_SECONDS), Connection(right, TIMEOUT_SECONDS)
    yield connections
    for connection in connections:
        connection.close()


@pytest.fixture
def connection_and_raw_socket():
    left, raw = socket.socketpair()
    connection = Connection(left, TIMEOUT_SECONDS)
    yield connection, raw
    connection.close()
    raw.close()


def test_messages_travel_in_both_directions(pair):
    first, second = pair

    first.send_message("PING", {"n": 1})
    assert second.receive_message().payload == {"n": 1}
    second.send_message("PONG")
    assert first.receive_message().type == "PONG"


def test_close_is_repeatable_and_the_context_manager_closes():
    left, right = socket.socketpair()
    right.close()

    with Connection(left, TIMEOUT_SECONDS) as connection:
        assert not connection.closed
    connection.close()

    assert connection.closed


def test_a_closed_connection_cannot_be_used(pair):
    first, _ = pair
    first.close()

    with pytest.raises(ConnectionClosedError):
        first.send_message("PING")
    with pytest.raises(ConnectionClosedError):
        first.receive_message()


def test_close_from_another_thread_wakes_a_waiting_receive():
    left, right = socket.socketpair()
    connection = Connection(left, LONG_TIMEOUT_SECONDS)
    errors, waiting = [], threading.Event()

    def receive():
        waiting.set()
        try:
            connection.receive_message()
        except NetworkError as error:
            errors.append(error)

    thread = threading.Thread(target=receive, daemon=True)
    thread.start()
    assert waiting.wait(TIMEOUT_SECONDS)
    connection.close()
    thread.join(TIMEOUT_SECONDS)
    right.close()

    assert not thread.is_alive()
    assert isinstance(errors[0], ConnectionClosedError)


def test_a_socket_closed_during_the_wait_is_reported_as_closed(pair, monkeypatch):
    first, _ = pair

    def closed_descriptor(*args, **kwargs):
        raise ValueError("file descriptor cannot be a negative integer (-1)")

    monkeypatch.setattr("core.networking.connection.select.select", closed_descriptor)

    with pytest.raises(ConnectionClosedError):
        first.receive_message()


def test_a_frame_arriving_slowly_hits_one_total_deadline():
    # Every byte arrives in time for a per-call timeout, but the whole frame takes 5 seconds.
    left, right = socket.socketpair()
    connection = Connection(left, DEADLINE_SECONDS)
    frame = TRICKLE_PAYLOAD_BYTES.to_bytes(4, "big") + bytes(TRICKLE_PAYLOAD_BYTES)
    stop = threading.Event()

    def trickle():
        for byte in frame:
            if stop.wait(TRICKLE_INTERVAL_SECONDS):
                return
            try:
                right.send(bytes([byte]))
            except OSError:
                return

    thread = threading.Thread(target=trickle, daemon=True)
    thread.start()
    started_at = time.monotonic()

    with pytest.raises(NetworkTimeoutError):
        connection.receive_message()
    elapsed = time.monotonic() - started_at
    stop.set()
    thread.join(TIMEOUT_SECONDS)
    right.close()

    assert elapsed < len(frame) * TRICKLE_INTERVAL_SECONDS / 2
    assert connection.closed


def test_sending_to_a_peer_that_does_not_read_times_out_and_closes():
    left, right = socket.socketpair()
    connection = Connection(left, DEADLINE_SECONDS)

    with pytest.raises(NetworkTimeoutError):
        for _ in range(MAX_SENDS_BEFORE_BLOCKING):
            connection.send_message("DATA", BLOCKING_MESSAGE)
    right.close()

    assert connection.closed


def test_close_from_another_thread_wakes_a_blocked_send():
    left, right = socket.socketpair()
    connection = Connection(left, LONG_TIMEOUT_SECONDS)
    errors, sending = [], threading.Event()

    def send():
        sending.set()
        try:
            connection.sendall(bytes(UNABSORBABLE_SEND_BYTES))
        except OSError as error:
            errors.append(error)

    thread = threading.Thread(target=send, daemon=True)
    thread.start()
    assert sending.wait(TIMEOUT_SECONDS)
    connection.close()
    thread.join(TIMEOUT_SECONDS)
    right.close()

    assert not thread.is_alive()
    assert errors


def test_an_invalid_incoming_message_closes_the_connection(connection_and_raw_socket):
    connection, raw = connection_and_raw_socket
    raw.sendall(encode_frame(b"not json"))

    with pytest.raises(MessageFormatError):
        connection.receive_message()
    assert connection.closed


def test_a_message_that_cannot_be_encoded_leaves_the_connection_open(pair):
    first, _ = pair

    with pytest.raises(MessageFormatError):
        first.send_message("not a valid type")
    assert not first.closed


def test_connect_errors_are_translated(monkeypatch):
    def timeout(*args, **kwargs):
        raise TimeoutError

    def refused(*args, **kwargs):
        raise ConnectionRefusedError

    monkeypatch.setattr(socket, "create_connection", timeout)
    with pytest.raises(NetworkTimeoutError):
        Connection.connect("127.0.0.1", 1)
    monkeypatch.setattr(socket, "create_connection", refused)
    with pytest.raises(NetworkError):
        Connection.connect("127.0.0.1", 1)


def test_an_idle_receive_waits_without_a_deadline_but_the_frame_keeps_its_deadline():
    left, right = socket.socketpair()
    short, sender = Connection(left, DEADLINE_SECONDS), Connection(right, TIMEOUT_SECONDS)
    received = []
    reader = threading.Thread(target=lambda: received.append(short.receive_message(idle=True)))
    reader.start()

    time.sleep(DEADLINE_SECONDS * 2)  # longer than the timeout, and nothing is wrong
    assert reader.is_alive() and not short.closed
    sender.send_message("PING", {"n": 1})
    reader.join(TIMEOUT_SECONDS)

    assert received[0].payload == {"n": 1}
    with pytest.raises(NetworkTimeoutError):  # without idle the old deadline still applies
        short.receive_message()
    assert short.closed
    sender.close()


def test_closing_wakes_an_idle_receive():
    left, right = socket.socketpair()
    connection, other = Connection(left, TIMEOUT_SECONDS), Connection(right, TIMEOUT_SECONDS)
    errors = []

    def wait():
        try:
            connection.receive_message(idle=True)
        except NetworkError as error:
            errors.append(error)

    reader = threading.Thread(target=wait)
    reader.start()
    time.sleep(0.2)

    connection.close()
    reader.join(TIMEOUT_SECONDS)

    assert not reader.is_alive() and isinstance(errors[0], ConnectionClosedError)
    other.close()


def test_tcp_connections_probe_an_idle_peer_with_keepalive():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen()
    client = Connection.connect("127.0.0.1", listener.getsockname()[1], TIMEOUT_SECONDS)
    accepted, _ = listener.accept()
    server_side = Connection(accepted, TIMEOUT_SECONDS)
    try:
        for connection in (client, server_side):
            assert connection._sock.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE)
            idle = getattr(socket, "TCP_KEEPIDLE", None) or getattr(socket, "TCP_KEEPALIVE", None)
            if idle is not None and sys.platform != "win32":
                assert connection._sock.getsockopt(socket.IPPROTO_TCP, idle) == 30
    finally:
        client.close()
        server_side.close()
        listener.close()
