from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding

from core.certificates.constants import MAX_CERTIFICATE_SIZE_BYTES
from core.certificates.exceptions import CertificateRequestError


def certificate_to_der(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(Encoding.DER)


def certificate_to_pem(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(Encoding.PEM)


def _load(data: bytes, loader) -> x509.Certificate:
    if not isinstance(data, bytes) or not 1 <= len(data) <= MAX_CERTIFICATE_SIZE_BYTES:
        raise CertificateRequestError("certificate has an invalid size")
    try:
        return loader(data)
    except (ValueError, x509.InvalidVersion):  # a version field outside the X.509 versions
        raise CertificateRequestError("invalid certificate") from None


def load_certificate_der(data: bytes) -> x509.Certificate:
    return _load(data, x509.load_der_x509_certificate)


def load_certificate_pem(data: bytes) -> x509.Certificate:
    return _load(data, x509.load_pem_x509_certificate)
