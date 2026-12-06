import threading
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID

from core.certificates.constants import (
    CA_VALIDITY_DAYS,
    CLOCK_SKEW_TOLERANCE,
    DEFAULT_CLIENT_VALIDITY_DAYS,
    ISSUER_COMMON_NAME,
    MAX_CLIENT_VALIDITY_DAYS,
)
from core.certificates.validation import (
    ensure_enrolled,
    parse_certificate_request,
    validate_enrollment_table,
)
from core.crypto.hashing import public_key_fingerprint
from core.crypto.rsa import generate_rsa_private_key
from core.crypto.signatures import PSS_PADDING

_NO_KEY_USAGE = {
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


def _key_usage(**enabled: bool) -> x509.KeyUsage:
    return x509.KeyUsage(**{**_NO_KEY_USAGE, **enabled})


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


class CertificateAuthority:
    """Creates its own key pair and self-signed certificate, then certifies enrolled clients.

    The CA private key exists only in memory. A new CA (new key, new certificate) is created every
    time, so clients that trusted the previous CA certificate do not trust this one.
    `enrolled_clients` maps a subject ID to the approved fingerprint of its public key.
    """

    def __init__(
        self,
        enrolled_clients: Mapping[str, str],
        client_validity_days: int = DEFAULT_CLIENT_VALIDITY_DAYS,
    ) -> None:
        if not 1 <= client_validity_days <= MAX_CLIENT_VALIDITY_DAYS:
            raise ValueError(f"client validity must be 1 to {MAX_CLIENT_VALIDITY_DAYS} days")
        validate_enrollment_table(enrolled_clients)  # fail closed: a bad table starts no CA
        self._enrolled_clients = dict(enrolled_clients)
        self._client_validity = timedelta(days=client_validity_days)
        self._private_key = generate_rsa_private_key()
        self._lock = threading.Lock()
        self._issued_serials: set[int] = set()
        self._certificate = self._create_own_certificate()

    @property
    def certificate(self) -> x509.Certificate:
        return self._certificate

    @property
    def fingerprint(self) -> str:
        """SHA-256 over the DER SubjectPublicKeyInfo of the CA certificate, in hexadecimal."""
        return public_key_fingerprint(self._certificate.public_key())

    def issue_certificate(self, csr_der: bytes) -> x509.Certificate:
        """Certify the subject and key of a valid, enrolled certificate request.

        The certificate is built from the subject ID and the public key only. Extensions in the
        request are ignored, so a request can never ask for CA rights.
        """
        request = parse_certificate_request(csr_der)
        ensure_enrolled(self._enrolled_clients, request)
        public_key = request.public_key
        with self._lock:
            builder = self._builder(_name(request.subject_id), public_key, self._client_validity)
            certificate = (
                builder.add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
                .add_extension(_key_usage(digital_signature=True, key_encipherment=True), True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), False)
                .add_extension(
                    x509.AuthorityKeyIdentifier.from_issuer_public_key(
                        self._private_key.public_key()
                    ),
                    False,
                )
                .sign(self._private_key, hashes.SHA256(), rsa_padding=PSS_PADDING)
            )
        return certificate

    def _create_own_certificate(self) -> x509.Certificate:
        public_key = self._private_key.public_key()
        builder = self._builder(
            _name(ISSUER_COMMON_NAME), public_key, timedelta(days=CA_VALIDITY_DAYS)
        )
        return (
            builder.add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
            .add_extension(_key_usage(key_cert_sign=True), True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(public_key), False)
            .sign(self._private_key, hashes.SHA256(), rsa_padding=PSS_PADDING)
        )

    def _builder(self, subject: x509.Name, public_key, validity: timedelta):
        now = datetime.now(UTC).replace(microsecond=0)
        issuer = _name(ISSUER_COMMON_NAME)
        return (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(public_key)
            .serial_number(self._new_serial())
            .not_valid_before(now - CLOCK_SKEW_TOLERANCE)
            .not_valid_after(now + validity)
        )

    def _new_serial(self) -> int:
        while True:
            serial = x509.random_serial_number()
            if serial not in self._issued_serials:
                self._issued_serials.add(serial)
                return serial
