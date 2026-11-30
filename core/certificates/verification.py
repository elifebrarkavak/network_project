"""Verification of certificates against one trusted CA.

This is an educational PKI with a single CA, not a general chain validator.

Every field of a certificate is untrusted until the CA signature has been verified.
"""

from datetime import UTC, datetime
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

from core.certificates.constants import FINGERPRINT_PATTERN, ISSUER_COMMON_NAME
from core.certificates.exceptions import CertificateRequestError, CertificateVerificationError
from core.certificates.serialization import load_certificate_pem
from core.certificates.validation import is_valid_subject_id
from core.crypto.exceptions import InvalidKeyError
from core.crypto.hashing import constant_time_equal, public_key_fingerprint
from core.crypto.signatures import PSS_PADDING
from core.crypto.validation import require_rsa_public_key

ALLOWED_CRITICAL_EXTENSIONS = (x509.BasicConstraints, x509.KeyUsage)


def _reject(reason: str) -> CertificateVerificationError:
    return CertificateVerificationError(reason)


def _common_name(name: x509.Name) -> str | None:
    attributes = list(name)
    if len(attributes) == 1 and attributes[0].oid == NameOID.COMMON_NAME:
        value = attributes[0].value
        return value if isinstance(value, str) else None
    return None


def _extension(certificate: x509.Certificate, extension_type: type):
    try:
        return certificate.extensions.get_extension_for_class(extension_type).value
    except x509.ExtensionNotFound:
        return None


def _rsa_public_key(certificate: x509.Certificate) -> RSAPublicKey:
    try:
        public_key = certificate.public_key()
        require_rsa_public_key(public_key)
    except (InvalidKeyError, ValueError, UnsupportedAlgorithm):
        raise _reject("the certificate has an unsupported public key") from None
    return public_key


def _check_signature(certificate: x509.Certificate, issuer_public_key: RSAPublicKey) -> None:
    """Accept only RSA-PSS (SHA-256, MGF1-SHA256, salt length 32), verified over the TBS bytes."""
    parameters = certificate.signature_algorithm_parameters
    if (
        certificate.signature_algorithm_oid != SignatureAlgorithmOID.RSASSA_PSS
        or not isinstance(certificate.signature_hash_algorithm, hashes.SHA256)
        or not isinstance(parameters, padding.PSS)
        or not isinstance(parameters.mgf, padding.MGF1)
    ):
        raise _reject("unsupported signature algorithm")
    try:
        issuer_public_key.verify(
            certificate.signature, certificate.tbs_certificate_bytes, PSS_PADDING, hashes.SHA256()
        )
    except InvalidSignature:
        raise _reject("the signature is not valid") from None


def _check_validity(certificate: x509.Certificate, now: datetime) -> None:
    if now < certificate.not_valid_before_utc:
        raise _reject("the certificate is not valid yet")
    if now > certificate.not_valid_after_utc:
        raise _reject("the certificate has expired")


def _check_critical_extensions(certificate: x509.Certificate) -> None:
    for extension in certificate.extensions:
        if extension.critical and not isinstance(extension.value, ALLOWED_CRITICAL_EXTENSIONS):
            raise _reject("the certificate has an unsupported critical extension")


def _verify_ca_certificate(certificate: x509.Certificate, expected_fingerprint: str, now: datetime):
    if not isinstance(expected_fingerprint, str) or not FINGERPRINT_PATTERN.fullmatch(
        expected_fingerprint
    ):
        raise _reject("the expected CA fingerprint is not valid")
    public_key = _rsa_public_key(certificate)
    fingerprint = public_key_fingerprint(public_key)
    if not constant_time_equal(fingerprint.encode(), expected_fingerprint.encode()):
        raise _reject("the CA certificate does not match the expected fingerprint")
    if certificate.subject != certificate.issuer or _common_name(certificate.subject) != (
        ISSUER_COMMON_NAME
    ):
        raise _reject("this is not the expected self-signed CA certificate")
    _check_signature(certificate, public_key)
    basic_constraints = _extension(certificate, x509.BasicConstraints)
    if basic_constraints is None or not basic_constraints.ca:
        raise _reject("the certificate is not marked as a CA")
    key_usage = _extension(certificate, x509.KeyUsage)
    if key_usage is None or not key_usage.key_cert_sign:
        raise _reject("the CA certificate may not sign certificates")
    _check_critical_extensions(certificate)
    _check_validity(certificate, now)


def verify_ca_certificate(
    certificate: x509.Certificate, expected_fingerprint: str, now: datetime | None = None
) -> None:
    """Check a CA certificate against a fingerprint that the user got over a trusted channel."""
    try:
        _verify_ca_certificate(certificate, expected_fingerprint, now or datetime.now(UTC))
    except (ValueError, UnsupportedAlgorithm):
        raise _reject("the certificate is malformed or unsupported") from None


def load_trusted_ca_certificate(
    path: Path, expected_fingerprint: str, now: datetime | None = None
) -> x509.Certificate:
    """Load the trusted CA certificate from a local file and verify it (never from the network)."""
    try:
        data = Path(path).read_bytes()
    except OSError:
        raise _reject("cannot read the trusted CA certificate file") from None
    try:
        certificate = load_certificate_pem(data)
    except CertificateRequestError:
        raise _reject("the trusted CA certificate file does not contain a certificate") from None
    verify_ca_certificate(certificate, expected_fingerprint, now)
    return certificate


def _verify_client_certificate(
    certificate: x509.Certificate,
    ca_certificate: x509.Certificate,
    expected_subject_id: str,
    expected_public_key: RSAPublicKey | None,
    now: datetime,
) -> None:
    if not is_valid_subject_id(expected_subject_id):
        raise _reject("the expected subject ID is not valid")
    ca_public_key = _rsa_public_key(ca_certificate)
    _check_validity(ca_certificate, now)
    _check_signature(certificate, ca_public_key)
    if certificate.issuer != ca_certificate.subject:
        raise _reject("the certificate was not issued by the trusted CA")
    if _common_name(certificate.subject) != expected_subject_id:
        raise _reject("the subject ID is not the expected one")
    public_key = _rsa_public_key(certificate)
    if (
        expected_public_key is not None
        and public_key.public_numbers() != expected_public_key.public_numbers()
    ):
        raise _reject("the public key is not the expected key")
    _check_validity(certificate, now)
    if (
        certificate.not_valid_before_utc < ca_certificate.not_valid_before_utc
        or certificate.not_valid_after_utc > ca_certificate.not_valid_after_utc
    ):
        raise _reject("the certificate is valid for longer than the CA certificate")
    basic_constraints = _extension(certificate, x509.BasicConstraints)
    if basic_constraints is None or basic_constraints.ca:
        raise _reject("a client certificate must not be a CA")
    key_usage = _extension(certificate, x509.KeyUsage)
    if (
        key_usage is None
        or not key_usage.digital_signature
        or not key_usage.key_encipherment
        or key_usage.key_cert_sign
    ):
        raise _reject("the key usage of the certificate is not valid")
    _check_critical_extensions(certificate)


def verify_client_certificate(
    certificate: x509.Certificate,
    ca_certificate: x509.Certificate,
    expected_subject_id: str,
    expected_public_key: RSAPublicKey | None = None,
    now: datetime | None = None,
) -> None:
    """Accept a client certificate only if the trusted CA signed it for the expected client.

    `ca_certificate` must come from load_trusted_ca_certificate. When `expected_public_key` is given
    (a client checking its own certificate), the certificate must contain exactly that key.
    """
    try:
        _verify_client_certificate(
            certificate,
            ca_certificate,
            expected_subject_id,
            expected_public_key,
            now or datetime.now(UTC),
        )
    except (ValueError, UnsupportedAlgorithm):
        raise _reject("the certificate is malformed or unsupported") from None
