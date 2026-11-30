"""Builds certificates that differ from a valid one in exactly one way, for negative tests."""

from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

from core.certificates.constants import ISSUER_COMMON_NAME
from core.crypto.signatures import PSS_PADDING

CA_DAYS = 730
CLIENT_DAYS = 30
SKEW = timedelta(minutes=5)
NO_KEY_USAGE = {
    "digital_signature": False,
    "content_commitment": False,
    "key_encipherment": False,
    "data_encipherment": False,
    "key_agreement": False,
    "key_cert_sign": False,
    "crl_sign": False,
    "encipher_only": False,
    "decipher_only": False,
}


def name(common_name):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


def now():
    return datetime.now(UTC).replace(microsecond=0)


def critical_unknown_extension():
    return x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4"), b"\x05\x00"), True


def _public_key(key):
    """Accept a private key or a public key."""
    return key.public_key() if hasattr(key, "public_key") else key


def _finish(builder, signing_key, extensions, rsa_padding, hash_algorithm):
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical)
    kwargs = {} if rsa_padding is None else {"rsa_padding": rsa_padding}
    return builder.sign(signing_key, hash_algorithm or hashes.SHA256(), **kwargs)


def make_ca_certificate(
    key,
    *,
    common_name=ISSUER_COMMON_NAME,
    is_ca=True,
    key_cert_sign=True,
    rsa_padding=PSS_PADDING,
    hash_algorithm=None,
    extensions=(),
    not_before=None,
    not_after=None,
):
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(common_name))
        .issuer_name(name(common_name))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now() - SKEW)
        .not_valid_after(not_after or now() + timedelta(days=CA_DAYS))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=0 if is_ca else None), True)
        .add_extension(x509.KeyUsage(**{**NO_KEY_USAGE, "key_cert_sign": key_cert_sign}), True)
    )
    return _finish(builder, key, extensions, rsa_padding, hash_algorithm)


def make_client_certificate(
    ca_certificate,
    ca_key,
    subject_key,
    subject_id="client-a",
    *,
    issuer_name=None,
    is_ca=False,
    digital_signature=True,
    key_encipherment=True,
    key_cert_sign=False,
    rsa_padding=PSS_PADDING,
    hash_algorithm=None,
    extensions=(),
    not_before=None,
    not_after=None,
):
    issuer = ca_certificate.subject if issuer_name is None else name(issuer_name)
    usage = {
        **NO_KEY_USAGE,
        "digital_signature": digital_signature,
        "key_encipherment": key_encipherment,
        "key_cert_sign": key_cert_sign,
    }
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(subject_id))
        .issuer_name(issuer)
        .public_key(_public_key(subject_key))
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before or now() - SKEW)
        .not_valid_after(not_after or now() + timedelta(days=CLIENT_DAYS))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), True)
        .add_extension(x509.KeyUsage(**usage), True)
    )
    return _finish(builder, ca_key, extensions, rsa_padding, hash_algorithm)
