"""CA, Client A and Client B for loopback tests, set up like the manual flow."""

import dataclasses
import threading

from apps.client_common.service import Client
from apps.client_common.settings import ROLE_A, ROLE_B, ClientSettings
from core.certificates.serialization import certificate_to_pem
from core.crypto.hashing import public_key_fingerprint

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

    def start_responder(self, results=None, key_results=None, progress=None):
        server = self.b.start_responder(results, key_results, progress)
        self.responders.append(server)
        self.configure(self.a, responder_port=server.address[1])
        return server
