import hashlib
from datetime import timedelta

import pytest
from certificate_builders import (
    critical_unknown_extension,
    make_ca_certificate,
    make_client_certificate,
    name,
    now,
)
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from core.certificates.authority import CertificateAuthority
from core.certificates.exceptions import CertificateVerificationError
from core.certificates.serialization import (
    certificate_to_der,
    certificate_to_pem,
    load_certificate_der,
)
from core.certificates.verification import (
    load_trusted_ca_certificate,
    verify_ca_certificate,
    verify_client_certificate,
)
from core.crypto.rsa import generate_rsa_private_key
from core.crypto.signatures import PSS_PADDING

PSS_SHA512 = padding.PSS(padding.MGF1(hashes.SHA512()), salt_length=64)
OTHER_KEY_SIZE_BITS = 3072
ONE_SECOND = timedelta(seconds=1)


@pytest.fixture
def ca_key():
    return generate_rsa_private_key()


@pytest.fixture
def ca_certificate(ca_key):
    return make_ca_certificate(ca_key)


def fingerprint_of(certificate):
    der = certificate.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return hashlib.sha256(der).hexdigest()


def test_a_valid_ca_certificate_is_accepted(authority):
    verify_ca_certificate(authority.certificate, authority.fingerprint)


def test_the_trusted_ca_certificate_is_loaded_from_a_local_file(authority, tmp_path):
    path = tmp_path / "ca.pem"
    path.write_bytes(certificate_to_pem(authority.certificate))

    assert load_trusted_ca_certificate(path, authority.fingerprint) == authority.certificate


def test_a_ca_certificate_with_another_fingerprint_is_rejected(authority, enrolled_clients):
    other = CertificateAuthority(enrolled_clients)

    with pytest.raises(CertificateVerificationError, match="expected fingerprint"):
        verify_ca_certificate(authority.certificate, other.fingerprint)


@pytest.mark.parametrize("fingerprint", ["", "abcd", "g" * 64, "A" * 64, None])
def test_an_invalid_expected_fingerprint_is_rejected(authority, fingerprint):
    with pytest.raises(CertificateVerificationError, match="not valid"):
        verify_ca_certificate(authority.certificate, fingerprint)


def test_a_ca_certificate_with_a_broken_signature_is_rejected(authority):
    der = bytearray(certificate_to_der(authority.certificate))
    der[-1] ^= 0x01

    with pytest.raises(CertificateVerificationError, match="signature"):
        verify_ca_certificate(load_certificate_der(bytes(der)), authority.fingerprint)


def test_an_expired_or_future_ca_certificate_is_rejected(authority):
    certificate = authority.certificate

    with pytest.raises(CertificateVerificationError, match="expired"):
        verify_ca_certificate(
            certificate, authority.fingerprint, certificate.not_valid_after_utc + ONE_SECOND
        )
    with pytest.raises(CertificateVerificationError, match="not valid yet"):
        verify_ca_certificate(
            certificate, authority.fingerprint, certificate.not_valid_before_utc - ONE_SECOND
        )


CA_DEFECTS = {
    "not-a-ca": ({"is_ca": False}, "not marked as a CA"),
    "cannot-sign-certificates": ({"key_cert_sign": False}, "may not sign"),
    "other-name": ({"common_name": "Other CA"}, "self-signed CA"),
    "pkcs1v15-signature": ({"rsa_padding": None}, "signature algorithm"),
    "sha512-signature": (
        {"rsa_padding": PSS_SHA512, "hash_algorithm": hashes.SHA512()},
        "signature algorithm",
    ),
    "unknown-critical-extension": (
        {"extensions": [critical_unknown_extension()]},
        "critical extension",
    ),
}


def test_the_control_ca_certificate_is_accepted(ca_key, ca_certificate):
    verify_ca_certificate(ca_certificate, fingerprint_of(ca_certificate))


@pytest.mark.parametrize(("changes", "message"), CA_DEFECTS.values(), ids=CA_DEFECTS.keys())
def test_a_defective_ca_certificate_is_rejected(ca_key, changes, message):
    certificate = make_ca_certificate(ca_key, **changes)

    with pytest.raises(CertificateVerificationError, match=message):
        verify_ca_certificate(certificate, fingerprint_of(certificate))


def test_a_ca_with_another_key_size_is_rejected():
    key = generate_private_key(65537, OTHER_KEY_SIZE_BITS)
    certificate = make_ca_certificate(key)

    with pytest.raises(CertificateVerificationError, match="public key"):
        verify_ca_certificate(certificate, fingerprint_of(certificate))


def test_unusable_trusted_ca_files_are_rejected(authority, tmp_path, certificate_a):
    garbage = tmp_path / "garbage.pem"
    garbage.write_bytes(b"not a certificate")
    client = tmp_path / "client.pem"
    client.write_bytes(certificate_to_pem(certificate_a))

    for path in (tmp_path / "missing.pem", garbage, tmp_path):
        with pytest.raises(CertificateVerificationError):
            load_trusted_ca_certificate(path, authority.fingerprint)
    with pytest.raises(CertificateVerificationError, match="self-signed CA"):
        load_trusted_ca_certificate(client, fingerprint_of(certificate_a))


def test_a_valid_client_certificate_is_accepted(authority, certificate_a, client_a_key):
    verify_client_certificate(certificate_a, authority.certificate, "client-a")
    verify_client_certificate(
        certificate_a, authority.certificate, "client-a", client_a_key.public_key()
    )


def test_a_certificate_signed_by_another_ca_is_rejected(enrolled_clients, certificate_a):
    other_ca = CertificateAuthority(enrolled_clients)

    with pytest.raises(CertificateVerificationError, match="signature"):
        verify_client_certificate(certificate_a, other_ca.certificate, "client-a")


def test_a_modified_certificate_is_rejected(authority, certificate_a):
    der = certificate_to_der(certificate_a)
    position = der.index(b"client-a")
    modified = load_certificate_der(der[:position] + b"client-b" + der[position + 8 :])

    with pytest.raises(CertificateVerificationError, match="signature"):
        verify_client_certificate(modified, authority.certificate, "client-b")


def test_an_expired_or_future_client_certificate_is_rejected(authority, certificate_a):
    with pytest.raises(CertificateVerificationError, match="expired"):
        verify_client_certificate(
            certificate_a,
            authority.certificate,
            "client-a",
            now=certificate_a.not_valid_after_utc + ONE_SECOND,
        )
    with pytest.raises(CertificateVerificationError, match="not valid yet"):
        verify_client_certificate(
            certificate_a,
            authority.certificate,
            "client-a",
            now=certificate_a.not_valid_before_utc - ONE_SECOND,
        )


def test_an_expired_ca_makes_its_client_certificates_unacceptable(authority, certificate_a):
    with pytest.raises(CertificateVerificationError, match="expired"):
        verify_client_certificate(
            certificate_a,
            authority.certificate,
            "client-a",
            now=authority.certificate.not_valid_after_utc + ONE_SECOND,
        )


def test_the_wrong_subject_or_key_is_rejected(authority, certificate_a, outsider_key):
    with pytest.raises(CertificateVerificationError, match="subject ID"):
        verify_client_certificate(certificate_a, authority.certificate, "client-b")
    with pytest.raises(CertificateVerificationError, match="expected key"):
        verify_client_certificate(
            certificate_a, authority.certificate, "client-a", outsider_key.public_key()
        )
    with pytest.raises(CertificateVerificationError, match="expected subject ID"):
        verify_client_certificate(certificate_a, authority.certificate, "not valid!")


CLIENT_DEFECTS = {
    "marked-as-ca": ({"is_ca": True}, "must not be a CA"),
    "no-key-encipherment": ({"key_encipherment": False}, "key usage"),
    "no-digital-signature": ({"digital_signature": False}, "key usage"),
    "may-sign-certificates": ({"key_cert_sign": True}, "key usage"),
    "pkcs1v15-signature": ({"rsa_padding": None}, "signature algorithm"),
    "sha512-signature": (
        {"rsa_padding": PSS_SHA512, "hash_algorithm": hashes.SHA512()},
        "signature algorithm",
    ),
    "unknown-critical-extension": (
        {"extensions": [critical_unknown_extension()]},
        "critical extension",
    ),
    "other-issuer-name": ({"issuer_name": "Other CA"}, "not issued by"),
    "valid-longer-than-the-ca": (
        {"not_after": now() + timedelta(days=800)},
        "longer than the CA",
    ),
    "valid-before-the-ca": ({"not_before": now() - timedelta(days=1)}, "longer than the CA"),
}


def test_the_control_client_certificate_is_accepted(ca_key, ca_certificate, client_a_key):
    certificate = make_client_certificate(ca_certificate, ca_key, client_a_key)

    verify_client_certificate(certificate, ca_certificate, "client-a", client_a_key.public_key())


@pytest.mark.parametrize(("changes", "message"), CLIENT_DEFECTS.values(), ids=CLIENT_DEFECTS.keys())
def test_a_defective_client_certificate_is_rejected(
    ca_key, ca_certificate, client_a_key, changes, message
):
    certificate = make_client_certificate(ca_certificate, ca_key, client_a_key, **changes)

    with pytest.raises(CertificateVerificationError, match=message):
        verify_client_certificate(certificate, ca_certificate, "client-a")


def test_a_client_certificate_with_another_key_size_is_rejected(ca_key, ca_certificate):
    key = generate_private_key(65537, OTHER_KEY_SIZE_BITS)
    certificate = make_client_certificate(ca_certificate, ca_key, key)

    with pytest.raises(CertificateVerificationError, match="public key"):
        verify_client_certificate(certificate, ca_certificate, "client-a")


def test_a_client_certificate_without_basic_constraints_is_rejected(
    ca_key, ca_certificate, client_a_key
):
    builder = (
        x509.CertificateBuilder()
        .subject_name(name("client-a"))
        .issuer_name(ca_certificate.subject)
        .public_key(client_a_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now())
        .not_valid_after(now() + timedelta(days=1))
    )
    certificate = builder.sign(ca_key, hashes.SHA256(), rsa_padding=PSS_PADDING)

    with pytest.raises(CertificateVerificationError, match="must not be a CA"):
        verify_client_certificate(certificate, ca_certificate, "client-a")
