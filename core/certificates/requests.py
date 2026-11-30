from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from core.certificates.exceptions import CertificateRequestError
from core.certificates.validation import is_valid_subject_id
from core.crypto.signatures import PSS_PADDING
from core.crypto.validation import require_rsa_private_key


def create_certificate_request(private_key: RSAPrivateKey, subject_id: str) -> bytes:
    """Build a DER certificate request (PKCS #10) signed with RSA-PSS and SHA-256.

    The signature proves that the sender owns the private key. It does not prove who the sender is.
    """
    require_rsa_private_key(private_key)
    if not is_valid_subject_id(subject_id):
        raise CertificateRequestError("invalid subject ID")
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_id)])
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .sign(private_key, hashes.SHA256(), rsa_padding=PSS_PADDING)
    )
    return csr.public_bytes(Encoding.DER)
