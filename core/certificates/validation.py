from collections.abc import Mapping
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.x509.oid import NameOID, SignatureAlgorithmOID

from core.certificates.constants import FINGERPRINT_PATTERN, MAX_CSR_SIZE_BYTES, SUBJECT_ID_PATTERN
from core.certificates.exceptions import CertificateRequestError, EnrollmentError
from core.crypto.exceptions import InvalidKeyError
from core.crypto.hashing import constant_time_equal, public_key_fingerprint
from core.crypto.validation import require_rsa_public_key


@dataclass(frozen=True)
class CertificateRequest:
    """What the CA takes from a valid certificate request. Nothing else is copied."""

    subject_id: str
    public_key: RSAPublicKey


def is_valid_subject_id(value: object) -> bool:
    return isinstance(value, str) and SUBJECT_ID_PATTERN.fullmatch(value) is not None


def normalize_fingerprint(text: str) -> str | None:
    """Return a typed or pasted fingerprint as 64 lowercase hex digits, or None if it is not one.

    Spaces and colons are ignored, so a fingerprint copied from another tool is accepted.
    """
    cleaned = "".join(ch for ch in text.lower() if ch not in " :\t\r\n")
    return cleaned if FINGERPRINT_PATTERN.fullmatch(cleaned) else None


def _subject_id(subject: x509.Name) -> str:
    attributes = list(subject)
    if len(attributes) != 1 or attributes[0].oid != NameOID.COMMON_NAME:
        raise CertificateRequestError("the subject must be exactly one common name")
    subject_id = attributes[0].value
    if not is_valid_subject_id(subject_id):
        raise CertificateRequestError("invalid subject ID")
    return subject_id


def parse_certificate_request(csr_der: bytes) -> CertificateRequest:
    """Check a DER certificate request. The signature proves that the sender owns the key."""
    if not isinstance(csr_der, bytes) or not 1 <= len(csr_der) <= MAX_CSR_SIZE_BYTES:
        raise CertificateRequestError("request has an invalid size")
    try:
        csr = x509.load_der_x509_csr(csr_der)
        if csr.signature_algorithm_oid != SignatureAlgorithmOID.RSASSA_PSS or not isinstance(
            csr.signature_hash_algorithm, hashes.SHA256
        ):
            raise CertificateRequestError("the request must be signed with RSA-PSS and SHA-256")
        public_key = csr.public_key()
        require_rsa_public_key(public_key)
        if not csr.is_signature_valid:
            raise CertificateRequestError("the request signature is not valid")
        return CertificateRequest(_subject_id(csr.subject), public_key)
    except InvalidKeyError:
        raise CertificateRequestError("unsupported public key") from None
    except (ValueError, UnsupportedAlgorithm):
        raise CertificateRequestError("invalid certificate request") from None


def ensure_enrolled(enrolled_clients: Mapping[str, str], request: CertificateRequest) -> None:
    """Allow only a subject whose approved fingerprint matches the key. Fails closed."""
    approved = enrolled_clients.get(request.subject_id, "")
    fingerprint = public_key_fingerprint(request.public_key)
    if not approved or not constant_time_equal(approved.encode(), fingerprint.encode()):
        raise EnrollmentError
