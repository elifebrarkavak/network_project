import pytest

from core.certificates.constants import MAX_CERTIFICATE_SIZE_BYTES
from core.certificates.exceptions import CertificateRequestError
from core.certificates.serialization import (
    certificate_to_der,
    certificate_to_pem,
    load_certificate_der,
    load_certificate_pem,
)


def test_der_round_trip(authority, certificate_a):
    for certificate in (authority.certificate, certificate_a):
        assert load_certificate_der(certificate_to_der(certificate)) == certificate


def test_pem_round_trip(authority, certificate_a):
    for certificate in (authority.certificate, certificate_a):
        pem = certificate_to_pem(certificate)

        assert pem.startswith(b"-----BEGIN CERTIFICATE-----")
        assert load_certificate_pem(pem) == certificate


@pytest.mark.parametrize(
    "make_bad",
    [
        lambda der, pem: b"",
        lambda der, pem: b"garbage",
        lambda der, pem: der[:-5],
        lambda der, pem: der + b"extra",
        lambda der, pem: pem,
        lambda der, pem: "text",
        lambda der, pem: b"\x00" * (MAX_CERTIFICATE_SIZE_BYTES + 1),
    ],
    ids=["empty", "garbage", "truncated", "trailing-data", "pem-as-der", "text", "too-large"],
)
def test_invalid_der_is_rejected(certificate_a, make_bad):
    data = make_bad(certificate_to_der(certificate_a), certificate_to_pem(certificate_a))

    with pytest.raises(CertificateRequestError):
        load_certificate_der(data)


@pytest.mark.parametrize(
    "make_bad",
    [
        lambda der, pem: b"",
        lambda der, pem: b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
        lambda der, pem: pem[:-40],
        lambda der, pem: der,
        lambda der, pem: pem.decode(),
    ],
    ids=["empty", "garbage-body", "truncated", "der-as-pem", "text"],
)
def test_invalid_pem_is_rejected(certificate_a, make_bad):
    data = make_bad(certificate_to_der(certificate_a), certificate_to_pem(certificate_a))

    with pytest.raises(CertificateRequestError):
        load_certificate_pem(data)


def with_invalid_version(der):
    """The certificate with its version field set to 4, which X.509 does not define."""
    marker = b"\xa0\x03\x02\x01\x02"  # [0] EXPLICIT INTEGER 2, the version "v3"
    assert der.count(marker) == 1
    return der.replace(marker, b"\xa0\x03\x02\x01\x03")


def test_a_certificate_with_an_invalid_version_is_rejected_in_a_controlled_way(certificate_a):
    der = with_invalid_version(certificate_to_der(certificate_a))

    with pytest.raises(CertificateRequestError, match="invalid certificate"):
        load_certificate_der(der)
