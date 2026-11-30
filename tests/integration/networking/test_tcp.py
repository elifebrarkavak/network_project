import os
import socket
import threading
import time

import pytest

from core.networking.connection import Connection
from core.networking.constants import LOOPBACK_HOST, MAX_PAYLOAD_SIZE_BYTES
from core.networking.exceptions import (
    ConnectionClosedError,
    FramingError,
    MessageFormatError,
    NetworkError,
    NetworkTimeoutError,
)
from core.networking.framing import encode_frame
from core.networking.messages import b64_decode, b64_encode
from core.networking.server import Server

WAIT_SECONDS = 5.0
MAX_SHUTDOWN_SECONDS = 2.0
UNREAD_MESSAGE_CHARACTERS = 900_000
SMALL_RECEIVE_BUFFER_BYTES = 4096
BINARY_SIZE_BYTES = 700_000
SENDERS = 4
MESSAGES_PER_SENDER = 10
DATA_SIZE_CHARACTERS = 200_000


def pong_handler(connection):
    while True:
        message = connection.receive_message()
        if message.type == "PING":
            connection.send_message("PONG", message.payload)


def test_ping_pong(start_server, connect):
    client = connect(start_server(pong_handler))

    client.send_message("PING", {"n": 1})
    reply = client.receive_message()

    assert (reply.type, reply.payload) == ("PONG", {"n": 1})


def test_many_messages_arrive_in_order(start_server, connect):
    client = connect(start_server(pong_handler))
    count = 50

    for index in range(count):
        client.send_message("PING", {"index": index})
    indexes = [client.receive_message().payload["index"] for _ in range(count)]

    assert indexes == list(range(count))


def test_both_sides_can_send_first(start_server, connect):
    received, done = [], threading.Event()

    def handler(connection):
        connection.send_message("PING", {"from": "server"})
        received.append(connection.receive_message())
        done.set()

    client = connect(start_server(handler))

    assert client.receive_message().payload == {"from": "server"}
    client.send_message("PONG", {"from": "client"})
    assert done.wait(WAIT_SECONDS)
    assert received[0].payload == {"from": "client"}


def test_several_clients_at_the_same_time(start_server, connect):
    server = start_server(pong_handler)
    clients = [connect(server) for _ in range(3)]

    for number, client in enumerate(clients):
        client.send_message("PING", {"client": number})

    for number, client in reversed(list(enumerate(clients))):
        assert client.receive_message().payload == {"client": number}


def test_connections_above_the_limit_are_closed(start_server, connect):
    started, release = threading.Event(), threading.Event()

    def handler(connection):
        started.set()
        release.wait(WAIT_SECONDS)

    server = start_server(handler, max_connections=1)
    connect(server)
    assert started.wait(WAIT_SECONDS)
    second = connect(server)

    with pytest.raises(ConnectionClosedError):
        second.receive_message()
    release.set()


def test_peer_closing_the_connection_is_reported(start_server, connect):
    client = connect(start_server(lambda connection: connection.receive_message()))

    client.send_message("PING")

    with pytest.raises(ConnectionClosedError):
        client.receive_message()
    assert client.closed


def test_receive_timeout_closes_the_connection(start_server, connect):
    release = threading.Event()
    client = connect(start_server(lambda connection: release.wait(WAIT_SECONDS)), timeout=0.2)

    with pytest.raises(NetworkTimeoutError):
        client.receive_message()
    assert client.closed
    release.set()


MALFORMED_INPUT = {
    "partial-header": (b"\x00\x00", ConnectionClosedError),
    "partial-payload": (b"\x00\x00\x00\x0aabc", ConnectionClosedError),
    "zero-length": (b"\x00\x00\x00\x00", FramingError),
    "oversize-length": (b"\xff\xff\xff\xff", FramingError),
    "invalid-json": (encode_frame(b"not json"), MessageFormatError),
    "wrong-version": (
        encode_frame(b'{"version":2,"type":"PING","payload":{}}'),
        MessageFormatError,
    ),
}


@pytest.mark.parametrize(
    ("raw_data", "expected_error"), MALFORMED_INPUT.values(), ids=MALFORMED_INPUT.keys()
)
def test_malformed_input_ends_the_connection_cleanly(start_server, raw_data, expected_error):
    errors, done = [], threading.Event()

    def handler(connection):
        try:
            connection.receive_message()
        except NetworkError as error:
            errors.append(error)
        finally:
            done.set()

    server = start_server(handler)
    with socket.create_connection(server.address, timeout=WAIT_SECONDS) as raw:
        raw.sendall(raw_data)
        raw.shutdown(socket.SHUT_WR)
        assert done.wait(WAIT_SECONDS)
        try:
            closed_by_server = raw.recv(1) == b""
        except ConnectionResetError:
            closed_by_server = True

    assert type(errors[0]) is expected_error
    assert closed_by_server


def test_shutdown_closes_connections_and_stops_listening(start_server, connect):
    started = threading.Event()

    def handler(connection):
        started.set()
        connection.receive_message()

    server = start_server(handler)
    client = connect(server)
    assert started.wait(WAIT_SECONDS)

    started_at = time.monotonic()
    server.shutdown()

    assert time.monotonic() - started_at < MAX_SHUTDOWN_SECONDS
    with pytest.raises(ConnectionClosedError):
        client.receive_message()
    with pytest.raises(NetworkError):
        Connection.connect(*server.address, timeout=WAIT_SECONDS)
    server.shutdown()


def test_shutdown_is_not_delayed_by_a_peer_that_does_not_read(start_server):
    started = threading.Event()

    def handler(connection):
        started.set()
        while True:
            connection.send_message("DATA", {"data": "x" * UNREAD_MESSAGE_CHARACTERS})

    server = start_server(handler)
    with socket.socket() as silent_peer:
        silent_peer.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, SMALL_RECEIVE_BUFFER_BYTES)
        silent_peer.connect(server.address)
        assert started.wait(WAIT_SECONDS)

        started_at = time.monotonic()
        server.shutdown()

        assert time.monotonic() - started_at < MAX_SHUTDOWN_SECONDS


def test_server_as_context_manager_shuts_down():
    with Server(LOOPBACK_HOST, 0, pong_handler) as server:
        address = server.address

    with pytest.raises(NetworkError):
        Connection.connect(*address, timeout=WAIT_SECONDS)


def test_concurrent_senders_do_not_mix_frames(start_server, connect):
    total = SENDERS * MESSAGES_PER_SENDER
    received, done = [], threading.Event()

    def handler(connection):
        try:
            for _ in range(total):
                received.append(connection.receive_message())
        finally:
            done.set()

    client = connect(start_server(handler))

    def send(sender):
        for _ in range(MESSAGES_PER_SENDER):
            data = chr(ord("a") + sender) * DATA_SIZE_CHARACTERS
            client.send_message("DATA", {"sender": sender, "data": data})

    threads = [threading.Thread(target=send, args=(sender,)) for sender in range(SENDERS)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(WAIT_SECONDS)

    assert done.wait(WAIT_SECONDS)
    assert not any(thread.is_alive() for thread in threads)
    assert len(received) == total
    for message in received:
        sender = message.payload["sender"]
        assert message.payload["data"] == chr(ord("a") + sender) * DATA_SIZE_CHARACTERS


def test_binary_data_in_a_large_message_round_trip(start_server, connect):
    client = connect(start_server(pong_handler))
    data = os.urandom(BINARY_SIZE_BYTES)

    client.send_message("PING", {"data": b64_encode(data)})

    assert b64_decode(client.receive_message().payload["data"]) == data


def test_oversized_message_is_refused_and_the_connection_stays_usable(start_server, connect):
    client = connect(start_server(pong_handler))

    with pytest.raises(MessageFormatError):
        client.send_message("PING", {"data": "x" * MAX_PAYLOAD_SIZE_BYTES})
    assert not client.closed

    client.send_message("PING", {"n": 2})
    assert client.receive_message().payload == {"n": 2}


def test_server_cannot_listen_on_a_used_port_or_start_twice(start_server):
    server = start_server(pong_handler)

    with pytest.raises(NetworkError):
        Server(LOOPBACK_HOST, server.address[1], pong_handler).start()
    with pytest.raises(NetworkError):
        server.start()


def test_address_is_unavailable_before_start():
    with pytest.raises(NetworkError):
        Server(LOOPBACK_HOST, 0, pong_handler).address  # noqa: B018


def test_connecting_to_a_port_without_a_server_fails():
    with socket.socket() as probe:
        probe.bind((LOOPBACK_HOST, 0))
        free_port = probe.getsockname()[1]

    with pytest.raises(NetworkError):
        Connection.connect(LOOPBACK_HOST, free_port, timeout=WAIT_SECONDS)
