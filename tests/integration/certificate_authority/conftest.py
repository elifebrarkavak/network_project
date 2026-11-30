import pytest

from apps.certificate_authority.server import create_server
from apps.certificate_authority.settings import CASettings
from core.certificates.authority import CertificateAuthority

CA_TEST_TIMEOUT_SECONDS = 5.0


@pytest.fixture
def start_ca(enrolled_clients):
    servers = []

    def start(**overrides):
        options = {"enrolled_clients": enrolled_clients, **overrides}
        settings = CASettings(port=0, timeout_seconds=CA_TEST_TIMEOUT_SECONDS, **options)
        authority = CertificateAuthority(settings.enrolled_clients, settings.client_validity_days)
        server = create_server(settings, authority)
        server.start()
        servers.append(server)
        return server, authority

    yield start
    for server in servers:
        server.shutdown()
