import gc
import threading

import pytest

from apps.certificate_authority.server import create_server
from apps.certificate_authority.settings import CASettings
from core.certificates.authority import CertificateAuthority
from core.networking.connection import Connection
from core.networking.constants import LOOPBACK_HOST
from core.networking.server import Server

TEST_TIMEOUT_SECONDS = 5.0


@pytest.fixture(autouse=True)
def no_leaked_threads():
    yield
    gc.collect()
    leaked = [thread.name for thread in threading.enumerate() if thread.name.startswith("netsec-")]
    assert not leaked, f"server threads still running: {leaked}"


@pytest.fixture
def start_server():
    servers = []

    def start(handler, **options):
        server = Server(LOOPBACK_HOST, 0, handler, timeout=TEST_TIMEOUT_SECONDS, **options)
        server.start()
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.shutdown()


@pytest.fixture
def connect():
    connections = []

    def open_connection(server, timeout=TEST_TIMEOUT_SECONDS):
        host, port = server.address
        connection = Connection.connect(host, port, timeout)
        connections.append(connection)
        return connection

    yield open_connection
    for connection in connections:
        connection.close()


@pytest.fixture
def start_ca(enrolled_clients):
    servers = []

    def start(**overrides):
        options = {"enrolled_clients": enrolled_clients, **overrides}
        settings = CASettings(port=0, timeout_seconds=TEST_TIMEOUT_SECONDS, **options)
        authority = CertificateAuthority(settings.enrolled_clients, settings.client_validity_days)
        server = create_server(settings, authority)
        server.start()
        servers.append(server)
        return server, authority

    yield start
    for server in servers:
        server.shutdown()
