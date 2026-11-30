import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import NameOID

from core.certificates.constants import MAX_CSR_SIZE_BYTES
from core.certificates.exceptions import CertificateRequestError
from core.certificates.requests import create_certificate_request
from core.certificates.validation import is_valid_subject_id, parse_certificate_request
from core.crypto.exceptions import InvalidKeyError
from core.crypto.signatures import PSS_PADDING

SIGNATURE_BYTES = 256
OTHER_KEY_SIZE_BITS = 3072
PUBLIC_EXPONENT_3 = 3


def build_request(key, names, hash_algorithm=None, rsa_padding=PSS_PADDING, extensions=()):
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, value) for value in names])
    builder = x509.CertificateSigningRequestBuilder().subject_name(subject)
    for extension in extensions:
        builder = builder.add_extension(extension, critical=False)
    kwargs = {} if rsa_padding is None else {"rsa_padding": rsa_padding}
    request = builder.sign(key, hash_algorithm or hashes.SHA256(), **kwargs)
    return request.public_bytes(Encoding.DER)


def test_created_request_is_a_signed_pkcs10_request(client_a_key, request_a):
    request = x509.load_der_x509_csr(request_a)

    assert request.is_signature_valid
    assert request.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "client-a"
    assert request.public_key().public_numbers() == client_a_key.public_key().public_numbers()
    assert request.signature_algorithm_oid == x509.SignatureAlgorithmOID.RSASSA_PSS
    assert isinstance(request.signature_hash_algorithm, hashes.SHA256)


def test_valid_request_is_accepted(client_a_key, request_a):
    parsed = parse_certificate_request(request_a)

    assert parsed.subject_id == "client-a"
    assert parsed.public_key.public_numbers() == client_a_key.public_key().public_numbers()


def test_request_cannot_be_created_with_invalid_input(client_a_key):
    with pytest.raises(CertificateRequestError):
        create_certificate_request(client_a_key, "not valid")
    with pytest.raises(InvalidKeyError):
        create_certificate_request(client_a_key.public_key(), "client-a")


@pytest.mark.parametrize(
    "data",
    [b"", b"not a request", "text", None, b"x" * (MAX_CSR_SIZE_BYTES + 1)],
    ids=["empty", "garbage", "text", "none", "too-large"],
)
def test_malformed_or_oversized_input_is_rejected(data):
    with pytest.raises(CertificateRequestError):
        parse_certificate_request(data)


def test_a_valid_but_oversized_request_is_rejected(client_a_key):
    padding_extension = x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4"), bytes(5000))
    data = build_request(client_a_key, ["client-a"], extensions=[padding_extension])

    assert x509.load_der_x509_csr(data).is_signature_valid
    assert len(data) > MAX_CSR_SIZE_BYTES
    with pytest.raises(CertificateRequestError, match="size"):
        parse_certificate_request(data)


def test_truncated_and_extended_requests_are_rejected(request_a):
    for data in (request_a[:-10], request_a[:40], request_a + b"extra"):
        with pytest.raises(CertificateRequestError):
            parse_certificate_request(data)


def test_a_modified_signature_is_rejected(request_a):
    data = bytearray(request_a)
    data[-1] ^= 0x01

    with pytest.raises(CertificateRequestError, match="signature"):
        parse_certificate_request(bytes(data))


def test_a_signature_made_with_another_key_is_rejected(request_a, outsider_key):
    foreign = create_certificate_request(outsider_key, "client-a")
    spliced = request_a[:-SIGNATURE_BYTES] + foreign[-SIGNATURE_BYTES:]

    with pytest.raises(CertificateRequestError, match="signature"):
        parse_certificate_request(spliced)


def test_a_request_without_rsa_pss_sha256_is_rejected(client_a_key):
    requests = {
        "PKCS#1 v1.5": build_request(client_a_key, ["client-a"], rsa_padding=None),
        "SHA-512": build_request(
            client_a_key,
            ["client-a"],
            hashes.SHA512(),
            padding.PSS(padding.MGF1(hashes.SHA512()), salt_length=64),
        ),
    }
    for data in requests.values():
        with pytest.raises(CertificateRequestError, match="RSA-PSS"):
            parse_certificate_request(data)


def test_unsupported_public_keys_are_rejected():
    keys = [
        generate_private_key(65537, OTHER_KEY_SIZE_BITS),
        generate_private_key(PUBLIC_EXPONENT_3, 2048),
    ]
    for key in keys:
        with pytest.raises(CertificateRequestError, match="public key"):
            parse_certificate_request(build_request(key, ["client-a"]))
    with pytest.raises(CertificateRequestError):
        parse_certificate_request(
            build_request(ec.generate_private_key(ec.SECP256R1()), ["client-a"], rsa_padding=None)
        )


@pytest.mark.parametrize(
    "names",
    [["client a"], ["-client"], ["x" * 33], ["klient-ü"], ["a\nb"], ["client-a", "other"], []],
    ids=["space", "leading-dash", "too-long", "non-ascii", "newline", "two-attributes", "empty"],
)
def test_invalid_subjects_are_rejected(client_a_key, names):
    with pytest.raises(CertificateRequestError):
        parse_certificate_request(build_request(client_a_key, names))


def test_a_subject_that_is_not_a_common_name_is_rejected(client_a_key):
    subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "client-a")])
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(subject)
        .sign(client_a_key, hashes.SHA256(), rsa_padding=PSS_PADDING)
    )

    with pytest.raises(CertificateRequestError, match="common name"):
        parse_certificate_request(request.public_bytes(Encoding.DER))


@pytest.mark.parametrize(
    ("value", "valid"),
    [
        ("client-a", True),
        ("A", True),
        ("a_b-9", True),
        ("x" * 32, True),
        ("x" * 33, False),
        ("", False),
        ("_a", False),
        ("a b", False),
        ("ä", False),
        ("a\n", False),
        (None, False),
        (5, False),
    ],
)
def test_subject_id_rules(value, valid):
    assert is_valid_subject_id(value) is valid
