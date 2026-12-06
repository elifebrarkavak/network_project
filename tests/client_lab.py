"""CA, Client A and Client B for loopback tests, set up like the manual flow."""

import base64
import dataclasses
import threading

import pytest

from apps.client_common.service import Client
from apps.client_common.settings import ROLE_A, ROLE_B, ClientSettings
from core.certificates.serialization import certificate_to_pem
from core.crypto.hashing import public_key_fingerprint
from core.networking.connection import Connection
from core.networking.exceptions import NetworkError
from core.protocols.certificate_exchange import initiate_exchange
from core.protocols.master_key_exchange import initiate_master_key_exchange

WAIT_SECONDS = 5.0


class Results:
    """Collects what the responder reports, and lets a test wait for it without sleeping."""

    def __init__(self):
        self.items = []
        self.done = threading.Event()

    def __call__(self, result):
        self.items.append(result)
        self.done.set()

    def first(self):
        assert self.done.wait(WAIT_SECONDS), "the responder reported nothing"
        return self.items[0]


class Lab:
    """CA, Client A and Client B, set up like the manual flow: keys first, then the CA."""

    def __init__(self, tmp_path, start_ca):
        self.tmp_path = tmp_path
        self.start_ca = start_ca
        self.a = Client(ClientSettings(ROLE_A, "client-a", "client-b"))
        self.b = Client(ClientSettings(ROLE_B, "client-b", "client-a", responder_port=0))
        self.enrolled = {"client-a": self.a.fingerprint, "client-b": self.b.fingerprint}
        self.responders = []
        self.ca_server, self.authority = start_ca(enrolled_clients=self.enrolled)
        self.trust(self.authority.certificate, self.ca_server.address[1])

    def configure(self, client, **changes):
        client.settings = dataclasses.replace(client.settings, **changes)

    def trust(self, ca_certificate, ca_port, fingerprint=None):
        path = self.tmp_path / "ca.pem"
        path.write_bytes(certificate_to_pem(ca_certificate))
        for client in (self.a, self.b):
            self.configure(
                client,
                ca_port=ca_port,
                ca_certificate_path=path,
                ca_fingerprint=fingerprint or public_key_fingerprint(ca_certificate.public_key()),
                timeout_seconds=WAIT_SECONDS,
            )

    def obtain_certificates(self):
        self.a.obtain_certificate()
        self.b.obtain_certificate()

    def start_responder(
        self,
        results=None,
        key_results=None,
        progress=None,
        session_results=None,
        secure_session=None,
    ):
        server = self.b.start_responder(
            results, key_results, progress, session_results, secure_session
        )
        self.responders.append(server)
        self.configure(self.a, responder_port=server.address[1])
        return server


class RecordingConnection(Connection):
    """A connection that remembers every message it sent and received."""

    def __init__(self, sock, timeout):
        super().__init__(sock, timeout)
        self.sent = []
        self.received = []

    def send_message(self, message_type, payload=None):
        self.sent.append((message_type, payload))
        super().send_message(message_type, payload)

    def receive_message(self):
        message = super().receive_message()
        self.received.append((message.type, message.payload))
        return message


def dial(lab):
    settings = lab.a.settings
    return RecordingConnection.connect(
        settings.responder_host, settings.responder_port, settings.timeout_seconds
    )


def exchange_certificates(lab, connection):
    return initiate_exchange(connection, lab.a.certificate, lab.a.ca_certificate, "client-b")


def run_master_key_exchange(lab, connection, peer_certificate):
    return initiate_master_key_exchange(
        connection,
        lab.a._private_key,
        lab.a.certificate,
        peer_certificate,
        lab.a.ca_certificate,
        "client-a",
        "client-b",
    )


def types(messages):
    return [message_type for message_type, _ in messages]


def tampered(payload):
    data = bytearray(base64.b64decode(payload["ciphertext"]))
    data[20] ^= 1
    return {**payload, "ciphertext": base64.b64encode(bytes(data)).decode()}


def next_result(results):
    return results.get(timeout=WAIT_SECONDS)


def assert_closed_by_the_other_side(connection):
    with pytest.raises(NetworkError):
        connection.receive_message()
    assert connection.closed


class Relay:
    """A TCP relay between a client and a listener that records every byte in both directions.

    It shows what a network observer would capture, and how many connections were used.
    """

    def __init__(self, target_host, target_port):
        import socket

        self.captured = {"to_listener": bytearray(), "to_client": bytearray()}
        self.connections = 0
        self._target = (target_host, target_port)
        self._listener = socket.socket()
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen()
        self._sockets = [self._listener]
        self._threads = []
        self.port = self._listener.getsockname()[1]
        self._spawn(self._accept_loop)

    def _spawn(self, function, *args):
        thread = threading.Thread(target=function, args=args, daemon=True)
        self._threads.append(thread)
        thread.start()

    def _accept_loop(self):
        import socket

        while True:
            try:
                client, _ = self._listener.accept()
                upstream = socket.create_connection(self._target)
            except OSError:
                return
            self.connections += 1
            self._sockets += [client, upstream]
            self._spawn(self._pump, client, upstream, "to_listener")
            self._spawn(self._pump, upstream, client, "to_client")

    def _pump(self, source, destination, direction):
        try:
            while data := source.recv(65536):
                self.captured[direction] += data
                destination.sendall(data)
        except OSError:
            pass
        finally:
            for sock in (source, destination):
                try:
                    sock.shutdown(2)
                except OSError:
                    pass

    def message_types(self, direction):
        """The message types of one direction, read from the recorded frames."""
        import json

        data, types, offset = bytes(self.captured[direction]), [], 0
        while offset + 4 <= len(data):
            length = int.from_bytes(data[offset : offset + 4], "big")
            if offset + 4 + length > len(data):
                break
            types.append(json.loads(data[offset + 4 : offset + 4 + length])["type"])
            offset += 4 + length
        return types

    def close(self):
        for sock in self._sockets:
            try:
                sock.close()
            except OSError:
                pass
        for thread in self._threads:
            thread.join(2)
