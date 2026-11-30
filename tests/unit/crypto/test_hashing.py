import hashlib

import pytest
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from core.crypto.exceptions import InvalidInputError, InvalidKeyError
from core.crypto.hashing import (
    constant_time_equal,
    public_key_fingerprint,
    sha256_digest,
    sha256_hex,
)
from core.crypto.rsa import public_key_from_pem, public_key_to_pem

SHA256_VECTORS = [
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ),
]


@pytest.mark.parametrize(("data", "expected_hex"), SHA256_VECTORS)
def test_sha256_known_answer_vectors(data, expected_hex):
    assert sha256_hex(data) == expected_hex
    assert sha256_digest(data) == bytes.fromhex(expected_hex)


def test_sha256_rejects_text():
    with pytest.raises(InvalidInputError):
        sha256_digest("abc")


def test_fingerprint_is_sha256_of_the_der_public_key(public_key):
    der = public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    fingerprint = public_key_fingerprint(public_key)

    assert fingerprint == hashlib.sha256(der).hexdigest()
    assert len(fingerprint) == 64
    assert fingerprint == fingerprint.lower()


def test_fingerprint_is_the_same_after_a_pem_round_trip(public_key):
    restored = public_key_from_pem(public_key_to_pem(public_key))

    assert public_key_fingerprint(restored) == public_key_fingerprint(public_key)


def test_different_keys_have_different_fingerprints(public_key, other_public_key):
    assert public_key_fingerprint(public_key) != public_key_fingerprint(other_public_key)


@pytest.mark.parametrize("not_a_public_key", ["text", b"bytes", None])
def test_fingerprint_rejects_anything_but_a_public_key(not_a_public_key):
    with pytest.raises(InvalidKeyError):
        public_key_fingerprint(not_a_public_key)


def test_fingerprint_rejects_a_private_key(private_key):
    with pytest.raises(InvalidKeyError):
        public_key_fingerprint(private_key)


@pytest.mark.parametrize(
    ("first", "second", "expected"),
    [
        (b"same", b"same", True),
        (b"", b"", True),
        (b"same", b"sama", False),
        (b"short", b"longer", False),
        (b"", b"x", False),
    ],
)
def test_constant_time_equal_results(first, second, expected):
    assert constant_time_equal(first, second) is expected


def test_constant_time_equal_rejects_text():
    with pytest.raises(InvalidInputError):
        constant_time_equal("abc", b"abc")
    with pytest.raises(InvalidInputError):
        constant_time_equal(b"abc", "abc")
