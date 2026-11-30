import pytest

from core.certificates.authority import CertificateAuthority
from core.certificates.requests import create_certificate_request


@pytest.fixture
def authority(enrolled_clients):
    return CertificateAuthority(enrolled_clients)


@pytest.fixture
def request_a(client_a_key):
    return create_certificate_request(client_a_key, "client-a")


@pytest.fixture
def certificate_a(authority, request_a):
    return authority.issue_certificate(request_a)
