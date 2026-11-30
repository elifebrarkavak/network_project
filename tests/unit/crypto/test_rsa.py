import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers, generate_private_key

from core.crypto.constants import (
    RSA_KEY_SIZE_BITS,
    RSA_OAEP_MAX_PLAINTEXT_BYTES,
    RSA_PUBLIC_EXPONENT,
)
from core.crypto.exceptions import DecryptionError, InvalidInputError, InvalidKeyError
from core.crypto.rsa import (
    generate_rsa_private_key,
    get_public_key,
    public_key_from_pem,
    public_key_to_pem,
    rsa_decrypt,
    rsa_encrypt,
)

OTHER_KEY_SIZE_BITS = 3072


def test_generated_key_is_rsa_2048_with_exponent_65537(private_key):
    assert private_key.key_size == RSA_KEY_SIZE_BITS == 2048
    assert private_key.public_key().public_numbers().e == RSA_PUBLIC_EXPONENT == 65537


def test_every_generated_key_is_new():
    assert generate_rsa_private_key().public_key().public_numbers().n != (
        generate_rsa_private_key().public_key().public_numbers().n
    )


def test_public_key_is_taken_from_the_private_key(private_key, public_key):
    assert public_key.public_numbers() == private_key.public_key().public_numbers()


def test_get_public_key_rejects_a_public_key(public_key):
    with pytest.raises(InvalidKeyError):
        get_public_key(public_key)


def test_oaep_plaintext_limit_is_190_bytes():
    assert RSA_OAEP_MAX_PLAINTEXT_BYTES == 190


@pytest.mark.parametrize(
    "plaintext",
    [b"", b"hello", bytes(range(190))],
    ids=["empty", "short", "limit-190-bytes"],
)
def test_encryption_round_trip(private_key, public_key, plaintext):
    assert rsa_decrypt(private_key, rsa_encrypt(public_key, plaintext)) == plaintext


@pytest.mark.parametrize("size", [191, 192, 1000])
def test_plaintext_above_the_limit_is_rejected_not_split(public_key, size):
    with pytest.raises(InvalidInputError):
        rsa_encrypt(public_key, bytes(size))


def test_oaep_encryption_is_randomized(private_key, public_key):
    first = rsa_encrypt(public_key, b"same message")
    second = rsa_encrypt(public_key, b"same message")

    assert first != second
    assert rsa_decrypt(private_key, first) == rsa_decrypt(private_key, second)


def test_wrong_private_key_cannot_decrypt(public_key, other_private_key):
    ciphertext = rsa_encrypt(public_key, b"secret")

    with pytest.raises(DecryptionError):
        rsa_decrypt(other_private_key, ciphertext)


def test_modified_ciphertext_is_rejected(private_key, public_key):
    ciphertext = bytearray(rsa_encrypt(public_key, b"secret"))
    ciphertext[0] ^= 0x01

    with pytest.raises(DecryptionError):
        rsa_decrypt(private_key, bytes(ciphertext))


@pytest.mark.parametrize("length", [0, 255, 257])
def test_ciphertext_of_wrong_length_is_rejected(private_key, length):
    with pytest.raises(DecryptionError):
        rsa_decrypt(private_key, bytes(length))


def test_every_decryption_failure_has_the_same_message(private_key, public_key, other_private_key):
    ciphertext = rsa_encrypt(public_key, b"secret")
    messages = set()
    for key, data in [
        (other_private_key, ciphertext),
        (private_key, bytes(256)),
        (private_key, b""),
    ]:
        with pytest.raises(DecryptionError) as error:
            rsa_decrypt(key, data)
        messages.add(str(error.value))

    assert messages == {"decryption failed"}


def test_wrong_argument_types_are_rejected(private_key, public_key):
    with pytest.raises(InvalidInputError):
        rsa_encrypt(public_key, "text")
    with pytest.raises(InvalidInputError):
        rsa_decrypt(private_key, "text")
    with pytest.raises(InvalidKeyError):
        rsa_encrypt(private_key, b"data")
    with pytest.raises(InvalidKeyError):
        rsa_decrypt(public_key, b"data")


def test_key_with_another_public_exponent_is_rejected(public_key):
    numbers = RSAPublicNumbers(e=3, n=public_key.public_numbers().n)

    with pytest.raises(InvalidKeyError):
        rsa_encrypt(numbers.public_key(), b"data")


def test_public_key_pem_round_trip(public_key):
    pem = public_key_to_pem(public_key)

    assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")
    assert public_key_from_pem(pem).public_numbers() == public_key.public_numbers()


@pytest.mark.parametrize("pem", [b"", b"not a pem", b"-----BEGIN PUBLIC KEY-----\nAAAA\n"])
def test_invalid_pem_is_rejected(pem):
    with pytest.raises(InvalidKeyError):
        public_key_from_pem(pem)


def test_pem_of_another_key_type_or_size_is_rejected():
    other_keys = [
        ec.generate_private_key(ec.SECP256R1()),
        generate_private_key(RSA_PUBLIC_EXPONENT, OTHER_KEY_SIZE_BITS),
    ]
    for key in other_keys:
        pem = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        with pytest.raises(InvalidKeyError):
            public_key_from_pem(pem)


def test_private_key_pem_is_not_accepted_as_a_public_key(private_key):
    private_pem = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )

    with pytest.raises(InvalidKeyError):
        public_key_from_pem(private_pem)


def test_pem_must_be_bytes(public_key):
    with pytest.raises(InvalidInputError):
        public_key_from_pem("-----BEGIN PUBLIC KEY-----")
    with pytest.raises(InvalidKeyError):
        public_key_to_pem("not a key")
