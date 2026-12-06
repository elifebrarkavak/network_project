import hashlib
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

from core.certificates.authority import CertificateAuthority
from core.certificates.constants import CLOCK_SKEW_TOLERANCE, ISSUER_COMMON_NAME
from core.certificates.exceptions import EnrollmentError, EnrollmentTableError
from core.certificates.requests import create_certificate_request
from core.certificates.serialization import certificate_to_der, load_certificate_der
from core.crypto.hashing import public_key_fingerprint
from core.crypto.signatures import PSS_PADDING

UNUSED_USAGE_FLAGS = ["content_commitment", "data_encipherment", "key_agreement", "crl_sign"]


def common_name(name):
    return name.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value


def test_ca_creates_a_self_signed_rsa_pss_certificate(authority):
    certificate = authority.certificate
    public_key = certificate.public_key()

    assert certificate.subject == certificate.issuer
    assert common_name(certificate.subject) == ISSUER_COMMON_NAME == "Network Project CA"
    assert public_key.key_size == 2048
    assert public_key.public_numbers().e == 65537
    assert certificate.signature_algorithm_oid == SignatureAlgorithmOID.RSASSA_PSS
    assert isinstance(certificate.signature_hash_algorithm, hashes.SHA256)
    certificate.verify_directly_issued_by(certificate)


def test_ca_certificate_may_only_sign_certificates(authority):
    basic = authority.certificate.extensions.get_extension_for_class(x509.BasicConstraints)
    usage = authority.certificate.extensions.get_extension_for_class(x509.KeyUsage)

    assert basic.critical
    assert basic.value.ca is True
    assert basic.value.path_length == 0
    assert usage.critical
    assert usage.value.key_cert_sign
    assert not usage.value.digital_signature
    assert not usage.value.key_encipherment


def test_ca_certificate_dates_are_utc_and_current(authority):
    certificate = authority.certificate
    now = datetime.now(UTC)

    assert certificate.not_valid_before_utc.tzinfo == UTC
    assert certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc
    assert certificate.serial_number > 0


def test_ca_fingerprint_is_sha256_of_the_der_public_key(authority):
    der = authority.certificate.public_key().public_bytes(
        Encoding.DER, PublicFormat.SubjectPublicKeyInfo
    )

    assert authority.fingerprint == hashlib.sha256(der).hexdigest()


def test_every_ca_has_its_own_key(enrolled_clients):
    first = CertificateAuthority(enrolled_clients)
    second = CertificateAuthority(enrolled_clients)

    assert first.fingerprint != second.fingerprint
    assert first.certificate.serial_number != second.certificate.serial_number


def test_client_certificate_has_the_required_fields(authority, certificate_a, client_a_key):
    assert common_name(certificate_a.subject) == "client-a"
    assert certificate_a.issuer == authority.certificate.subject
    assert certificate_a.public_key().public_numbers() == client_a_key.public_key().public_numbers()
    assert certificate_a.serial_number > 0
    assert certificate_a.signature_algorithm_oid == SignatureAlgorithmOID.RSASSA_PSS
    assert isinstance(certificate_a.signature_hash_algorithm, hashes.SHA256)
    assert certificate_a.public_key().key_size == 2048


def test_client_certificate_is_valid_for_30_days_by_default(certificate_a):
    now = datetime.now(UTC)

    assert certificate_a.not_valid_before_utc.tzinfo == UTC
    assert certificate_a.not_valid_before_utc <= now <= certificate_a.not_valid_after_utc
    assert now - certificate_a.not_valid_before_utc >= timedelta(minutes=5)
    lifetime = certificate_a.not_valid_after_utc - certificate_a.not_valid_before_utc
    assert lifetime == timedelta(days=30) + CLOCK_SKEW_TOLERANCE


def test_client_validity_is_configurable(enrolled_clients, request_a):
    certificate = CertificateAuthority(enrolled_clients, 7).issue_certificate(request_a)

    lifetime = certificate.not_valid_after_utc - certificate.not_valid_before_utc
    assert lifetime == timedelta(days=7) + CLOCK_SKEW_TOLERANCE


@pytest.mark.parametrize("days", [0, -1, 366])
def test_invalid_validity_is_rejected(enrolled_clients, days):
    with pytest.raises(ValueError, match="validity"):
        CertificateAuthority(enrolled_clients, days)


def test_client_certificate_is_not_a_ca_and_has_the_right_key_usage(authority, certificate_a):
    extensions = certificate_a.extensions
    basic = extensions.get_extension_for_class(x509.BasicConstraints)
    usage = extensions.get_extension_for_class(x509.KeyUsage)
    authority_key_id = extensions.get_extension_for_class(x509.AuthorityKeyIdentifier)
    ca_key_id = authority.certificate.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)

    assert basic.critical
    assert basic.value.ca is False
    assert usage.critical
    assert usage.value.digital_signature
    assert usage.value.key_encipherment
    assert not usage.value.key_cert_sign
    assert not any(getattr(usage.value, flag) for flag in UNUSED_USAGE_FLAGS)
    assert authority_key_id.value.key_identifier == ca_key_id.value.digest


def test_ca_signature_on_the_client_certificate_verifies(authority, certificate_a):
    certificate_a.verify_directly_issued_by(authority.certificate)
    authority.certificate.public_key().verify(
        certificate_a.signature, certificate_a.tbs_certificate_bytes, PSS_PADDING, hashes.SHA256()
    )


def test_a_certificate_from_another_ca_is_rejected(enrolled_clients, certificate_a):
    other_ca = CertificateAuthority(enrolled_clients)

    with pytest.raises(InvalidSignature):
        certificate_a.verify_directly_issued_by(other_ca.certificate)


def test_a_modified_certificate_is_rejected(authority, certificate_a):
    der = certificate_to_der(certificate_a)
    position = der.index(b"client-a")
    modified = load_certificate_der(der[:position] + b"client-b" + der[position + 8 :])

    with pytest.raises(InvalidSignature):
        modified.verify_directly_issued_by(authority.certificate)


def test_extensions_in_the_request_are_not_copied(authority, client_a_key):
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "client-a")]))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(client_a_key, hashes.SHA256(), rsa_padding=PSS_PADDING)
    )

    certificate = authority.issue_certificate(request.public_bytes(Encoding.DER))

    basic = certificate.extensions.get_extension_for_class(x509.BasicConstraints)
    assert basic.value.ca is False


def test_serial_numbers_are_positive_and_unique(authority, request_a):
    serials = [authority.issue_certificate(request_a).serial_number for _ in range(20)]
    serials.append(authority.certificate.serial_number)

    assert all(serial > 0 for serial in serials)
    assert len(set(serials)) == len(serials)


def test_a_repeated_random_serial_number_is_not_reused(enrolled_clients, request_a, monkeypatch):
    draws = iter([5, 5, 5, 6])
    monkeypatch.setattr(
        "core.certificates.authority.x509.random_serial_number", lambda: next(draws)
    )

    authority = CertificateAuthority(enrolled_clients)
    certificate = authority.issue_certificate(request_a)

    assert (authority.certificate.serial_number, certificate.serial_number) == (5, 6)


def test_concurrent_requests_get_unique_serial_numbers(authority, client_a_key, client_b_key):
    requests = [
        create_certificate_request(client_a_key, "client-a"),
        create_certificate_request(client_b_key, "client-b"),
    ]

    with ThreadPoolExecutor(max_workers=8) as pool:
        certificates = list(pool.map(authority.issue_certificate, requests * 20))

    assert len({certificate.serial_number for certificate in certificates}) == len(certificates)
    for certificate in certificates:
        certificate.verify_directly_issued_by(authority.certificate)


def test_each_client_gets_its_own_certificate(authority, client_a_key, client_b_key):
    certificate_a = authority.issue_certificate(
        create_certificate_request(client_a_key, "client-a")
    )
    certificate_b = authority.issue_certificate(
        create_certificate_request(client_b_key, "client-b")
    )

    assert common_name(certificate_a.subject) != common_name(certificate_b.subject)
    assert (
        certificate_a.public_key().public_numbers() != certificate_b.public_key().public_numbers()
    )
    assert certificate_a.serial_number != certificate_b.serial_number


def test_a_key_cannot_get_a_certificate_for_another_clients_identity(authority, client_b_key):
    request = create_certificate_request(client_b_key, "client-a")

    with pytest.raises(EnrollmentError):
        authority.issue_certificate(request)


def test_an_unenrolled_subject_or_key_is_refused_with_one_message(
    authority, outsider_key, client_a_key
):
    requests = [
        create_certificate_request(outsider_key, "client-a"),
        create_certificate_request(outsider_key, "mallory"),
        create_certificate_request(client_a_key, "client-b"),
    ]
    messages = set()
    for request in requests:
        with pytest.raises(EnrollmentError) as error:
            authority.issue_certificate(request)
        messages.add(str(error.value))

    assert messages == {"certificate request is not allowed"}


def test_without_enrolled_clients_nobody_gets_a_certificate(request_a):
    with pytest.raises(EnrollmentError):
        CertificateAuthority({}).issue_certificate(request_a)


BAD_TABLES = {
    "one-key-for-two-ids": lambda fp: {"client-a": fp, "client-b": fp},
    "case-only-difference": lambda fp: {"client-a": fp, "client-b": fp.upper()},
    "placeholder": lambda fp: {"client-a": "0" * 64},
    "bad-id": lambda fp: {"bad id": fp},
    "short-fingerprint": lambda fp: {"client-a": fp[:-1]},
    "not-text": lambda fp: {"client-a": 5},
}


@pytest.mark.parametrize("make_table", BAD_TABLES.values(), ids=BAD_TABLES)
def test_a_ca_cannot_be_created_with_a_bad_enrollment_table(client_a_key, make_table):
    """The policy is in the CA itself, so every caller (command line, window, code) obeys it."""
    fingerprint = public_key_fingerprint(client_a_key.public_key())

    with pytest.raises(EnrollmentTableError):
        CertificateAuthority(make_table(fingerprint))


def test_a_ca_without_enrollment_certifies_nobody(client_a_key):
    authority = CertificateAuthority({})

    with pytest.raises(EnrollmentError):
        authority.issue_certificate(create_certificate_request(client_a_key, "client-a"))
