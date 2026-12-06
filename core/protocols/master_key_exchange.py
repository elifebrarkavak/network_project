"""Protocol 2: Client A (initiator) sends a Master Key Km to Client B (responder), four messages.

The order is the one of the instructor's PDF (page 3). Every RSA plaintext is raw bytes (no JSON or
Base64 inside the encryption), so messages 1 to 3 stay far below the 190-byte RSA-OAEP limit.

    (1) A to B  E(PUb, N1 || IDA)
    (2) B to A  E(PUa, N1 || N2 || IDB)      IDB is added: a security adaptation of the PDF
    (3) A to B  E(PUb, N2)
    (4) A to B  hybrid: wrapped_key = E(PUb, Kt), ciphertext = AES-256-GCM(Kt, Km || signature)

Message 4 adapts "E(PUb, E(PRa, Km))". RSA-PSS signs the context and Km. Km and the signature
(288 bytes) do not fit into one OAEP block, so a one-time AES key Kt, independent of Km, encrypts
them and RSA-OAEP wraps Kt. Kt is never used as Km or Ks. Nothing is split into RSA blocks.
The signed context names the protocol and its version, both identities, N1, N2 and the
fingerprints of both public keys. The AES-GCM associated data carries the same context
without Km, so message 4 of another session is rejected.

There is no fifth message: A cannot know that B accepted the key (Stage 7 may confirm it).
Every handshake is a new object with new nonces. After any failure the handshake is cleared and
the connection is closed. Python cannot guarantee that memory is wiped: values are only dropped.
"""

import enum
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from core.certificates.exceptions import CertificateError
from core.certificates.verification import verify_client_certificate
from core.crypto.aes import aes_gcm_decrypt, aes_gcm_encrypt
from core.crypto.constants import (
    PROTOCOL_NONCE_SIZE_BYTES,
    RSA_KEY_SIZE_BYTES,
    SYMMETRIC_KEY_SIZE_BYTES,
)
from core.crypto.exceptions import CryptoError
from core.crypto.hashing import constant_time_equal, public_key_fingerprint, sha256_digest
from core.crypto.randomness import generate_nonce, generate_symmetric_key
from core.crypto.rsa import get_public_key, rsa_decrypt, rsa_encrypt
from core.crypto.signatures import sign_message, verify_signature
from core.networking.connection import Connection
from core.networking.exceptions import MessageFormatError, NetworkError
from core.networking.messages import b64_decode, b64_encode
from core.protocols.encoding import encode_fields
from core.protocols.exceptions import MasterKeyExchangeError, ProtocolError

MASTER_KEY_MESSAGE_1 = "MASTER_KEY_1"
MASTER_KEY_MESSAGE_2 = "MASTER_KEY_2"
MASTER_KEY_MESSAGE_3 = "MASTER_KEY_3"
MASTER_KEY_MESSAGE_4 = "MASTER_KEY_4"

PROTOCOL_IDENTIFIER = b"NETSEC-MASTER-KEY"
PROTOCOL_VERSION = 1
SIGNATURE_PURPOSE = b"master-key-signature"
AAD_PURPOSE = b"message-4-aad"
CONTEXT_PURPOSE = b"handshake-context"

CIPHERTEXT_FIELD = "ciphertext"
WRAPPED_KEY_FIELD = "wrapped_key"
SIGNED_PACKAGE_SIZE_BYTES = SYMMETRIC_KEY_SIZE_BYTES + RSA_KEY_SIZE_BYTES

ProgressCallback = Callable[[str], None]
Payload = dict[str, object]


class HandshakeState(enum.Enum):
    """READY is the start. FAILED is the end after any error. The others belong to one role."""

    READY = "READY"
    # Initiator (Client A)
    NONCE_SENT = "NONCE_SENT"
    CHALLENGE_ANSWERED = "CHALLENGE_ANSWERED"
    KEY_SENT = "KEY_SENT"  # A generated and sent Km. This does not prove that B accepted it.
    # Responder (Client B)
    CHALLENGE_SENT = "CHALLENGE_SENT"
    CHALLENGE_VERIFIED = "CHALLENGE_VERIFIED"
    KEY_ACCEPTED = "KEY_ACCEPTED"  # B checked the signature and the context and accepted Km.
    FAILED = "FAILED"


@dataclass(frozen=True)
class MasterKeyResult:
    """The outcome of one handshake. `state` is KEY_SENT for A and KEY_ACCEPTED for B.

    `handshake_context` is a SHA-256 digest of the identities, the key fingerprints and the nonces
    of this handshake (not of Km). Later protocols bind their messages to it, so that they can only
    be used on top of this handshake.
    """

    master_key: bytes = field(repr=False)
    state: HandshakeState
    handshake_context: bytes = field(repr=False)


def _decode_fields(payload: Payload, names: tuple[str, ...]) -> list[bytes]:
    if set(payload) != set(names):
        raise MessageFormatError("a message field is missing or unexpected")
    return [b64_decode(payload[name]) for name in names]


class _Handshake:
    """What both roles share: the verified keys and identities and the values of one handshake."""

    _IS_INITIATOR: bool

    def __init__(
        self,
        own_private_key: RSAPrivateKey,
        own_certificate: x509.Certificate,
        peer_certificate: x509.Certificate,
        ca_certificate: x509.Certificate,
        own_id: str,
        peer_id: str,
    ) -> None:
        certificates = (own_certificate, peer_certificate, ca_certificate)
        if not all(isinstance(certificate, x509.Certificate) for certificate in certificates):
            raise MasterKeyExchangeError("the certificate exchange has not been completed")
        own_public_key = get_public_key(own_private_key)
        # The handshake starts only with certificates that are valid now and belong to these keys.
        verify_client_certificate(own_certificate, ca_certificate, own_id, own_public_key)
        verify_client_certificate(peer_certificate, ca_certificate, peer_id)
        self._private_key = own_private_key
        self._peer_public_key = peer_certificate.public_key()
        self._own_id = own_id.encode("ascii")
        self._peer_id = peer_id.encode("ascii")
        own_fingerprint = bytes.fromhex(public_key_fingerprint(own_public_key))
        peer_fingerprint = bytes.fromhex(public_key_fingerprint(self._peer_public_key))
        self._parties = (
            (self._own_id, self._peer_id, own_fingerprint, peer_fingerprint)
            if self._IS_INITIATOR
            else (self._peer_id, self._own_id, peer_fingerprint, own_fingerprint)
        )
        self._state = HandshakeState.READY
        self._n1: bytes | None = None
        self._n2: bytes | None = None
        self._master_key: bytes | None = None
        self._handshake_context: bytes | None = None

    @property
    def state(self) -> HandshakeState:
        return self._state

    @property
    def master_key(self) -> bytes | None:
        """Km, only after the key was sent (A) or accepted (B). Never from a failed handshake."""
        if self._state in (HandshakeState.KEY_SENT, HandshakeState.KEY_ACCEPTED):
            return self._master_key
        return None

    @property
    def handshake_context(self) -> bytes | None:
        """The digest that identifies this finished handshake (see MasterKeyResult)."""
        return self._handshake_context if self.master_key is not None else None

    def abort(self) -> None:
        """End the handshake and drop its nonces and key."""
        self._state = HandshakeState.FAILED
        self._n1 = self._n2 = self._master_key = self._handshake_context = None

    def _fail(self, reason: str) -> MasterKeyExchangeError:
        self.abort()
        return MasterKeyExchangeError(reason)

    def _expect(self, state: HandshakeState) -> None:
        if self._state is not state:
            raise self._fail("a master key message arrived out of order or twice")

    @contextmanager
    def _guard(self, number: int):
        """Turn any cryptographic or format error into one protocol failure (no details)."""
        try:
            yield
        except (CryptoError, MessageFormatError):
            raise self._fail(f"master key message {number} is not valid") from None

    def _encrypt(self, plaintext: bytes) -> Payload:
        return {CIPHERTEXT_FIELD: b64_encode(rsa_encrypt(self._peer_public_key, plaintext))}

    def _decrypt(self, payload: Payload) -> bytes:
        (ciphertext,) = _decode_fields(payload, (CIPHERTEXT_FIELD,))
        if len(ciphertext) != RSA_KEY_SIZE_BYTES:
            raise MessageFormatError("wrong RSA ciphertext size")
        return rsa_decrypt(self._private_key, ciphertext)

    def _bound_fields(self, purpose: bytes) -> tuple[bytes, ...]:
        initiator_id, responder_id, initiator_fingerprint, responder_fingerprint = self._parties
        return (
            PROTOCOL_IDENTIFIER,
            bytes([PROTOCOL_VERSION]),
            purpose,
            initiator_id,
            responder_id,
            self._n1,
            self._n2,
            initiator_fingerprint,
            responder_fingerprint,
        )

    def _associated_data(self) -> bytes:
        return encode_fields(*self._bound_fields(AAD_PURPOSE))

    def _signed_data(self, master_key: bytes) -> bytes:
        return encode_fields(*self._bound_fields(SIGNATURE_PURPOSE), master_key)

    def _finish(self, master_key: bytes, state: HandshakeState) -> None:
        """Keep Km and the context digest, drop the nonces."""
        self._handshake_context = sha256_digest(encode_fields(*self._bound_fields(CONTEXT_PURPOSE)))
        self._n1 = self._n2 = None
        self._master_key = master_key
        self._state = state


class MasterKeyInitiator(_Handshake):
    """Client A. States: READY, NONCE_SENT, CHALLENGE_ANSWERED, KEY_SENT (or FAILED)."""

    _IS_INITIATOR = True

    def create_message_1(self) -> Payload:
        self._expect(HandshakeState.READY)
        with self._guard(1):
            self._n1 = generate_nonce()
            payload = self._encrypt(self._n1 + self._own_id)
        self._state = HandshakeState.NONCE_SENT
        return payload

    def handle_message_2(self, payload: Payload) -> Payload:
        """Check N1 and the identity of B, then return message 3."""
        self._expect(HandshakeState.NONCE_SENT)
        with self._guard(2):
            plaintext = self._decrypt(payload)
            if len(plaintext) != 2 * PROTOCOL_NONCE_SIZE_BYTES + len(self._peer_id):
                raise self._fail("master key message 2 has an invalid size")
            n1 = plaintext[:PROTOCOL_NONCE_SIZE_BYTES]
            n2 = plaintext[PROTOCOL_NONCE_SIZE_BYTES : 2 * PROTOCOL_NONCE_SIZE_BYTES]
            responder_id = plaintext[2 * PROTOCOL_NONCE_SIZE_BYTES :]
            if not constant_time_equal(n1, self._n1):
                raise self._fail("the nonce N1 in message 2 is not the one that was sent")
            if not constant_time_equal(responder_id, self._peer_id):
                raise self._fail("the responder identity in message 2 is not the expected one")
            answer = self._encrypt(n2)
        self._n2 = n2
        self._state = HandshakeState.CHALLENGE_ANSWERED
        return answer

    def create_message_4(self) -> Payload:
        """Generate Km, sign it with its context, protect it and return message 4."""
        self._expect(HandshakeState.CHALLENGE_ANSWERED)
        with self._guard(4):
            master_key = generate_symmetric_key()
            signature = sign_message(self._private_key, self._signed_data(master_key))
            transport_key = generate_symmetric_key()  # Kt: one use, independent of Km
            ciphertext = aes_gcm_encrypt(
                transport_key, master_key + signature, self._associated_data()
            )
            payload = {
                WRAPPED_KEY_FIELD: b64_encode(rsa_encrypt(self._peer_public_key, transport_key)),
                CIPHERTEXT_FIELD: b64_encode(ciphertext),
            }
        self._finish(master_key, HandshakeState.KEY_SENT)
        return payload


class MasterKeyResponder(_Handshake):
    """Client B. States: READY, CHALLENGE_SENT, CHALLENGE_VERIFIED, KEY_ACCEPTED (or FAILED)."""

    _IS_INITIATOR = False

    def handle_message_1(self, payload: Payload) -> Payload:
        """Check the identity of A, create N2 and return message 2."""
        self._expect(HandshakeState.READY)
        with self._guard(1):
            plaintext = self._decrypt(payload)
            if len(plaintext) != PROTOCOL_NONCE_SIZE_BYTES + len(self._peer_id):
                raise self._fail("master key message 1 has an invalid size")
            n1 = plaintext[:PROTOCOL_NONCE_SIZE_BYTES]
            if not constant_time_equal(plaintext[PROTOCOL_NONCE_SIZE_BYTES:], self._peer_id):
                raise self._fail("the initiator identity in message 1 is not the expected one")
            n2 = generate_nonce()
            answer = self._encrypt(n1 + n2 + self._own_id)
        self._n1, self._n2 = n1, n2
        self._state = HandshakeState.CHALLENGE_SENT
        return answer

    def handle_message_3(self, payload: Payload) -> None:
        """A decrypted message 2, so A owns its private key: N2 must come back."""
        self._expect(HandshakeState.CHALLENGE_SENT)
        with self._guard(3):
            if not constant_time_equal(self._decrypt(payload), self._n2):
                raise self._fail("the nonce N2 in message 3 is not the one that was sent")
        self._state = HandshakeState.CHALLENGE_VERIFIED

    def handle_message_4(self, payload: Payload) -> None:
        """Accept Km only if decryption, authentication, signature and context are all valid."""
        self._expect(HandshakeState.CHALLENGE_VERIFIED)
        with self._guard(4):
            wrapped_key, ciphertext = _decode_fields(payload, (WRAPPED_KEY_FIELD, CIPHERTEXT_FIELD))
            if len(wrapped_key) != RSA_KEY_SIZE_BYTES:
                raise MessageFormatError("wrong RSA ciphertext size")
            transport_key = rsa_decrypt(self._private_key, wrapped_key)
            if len(transport_key) != SYMMETRIC_KEY_SIZE_BYTES:
                raise self._fail("the transport key has an invalid size")
            package = aes_gcm_decrypt(transport_key, ciphertext, self._associated_data())
            if len(package) != SIGNED_PACKAGE_SIZE_BYTES:
                raise self._fail("master key message 4 has an invalid size")
            master_key = package[:SYMMETRIC_KEY_SIZE_BYTES]
            signature = package[SYMMETRIC_KEY_SIZE_BYTES:]
            if not verify_signature(
                self._peer_public_key, self._signed_data(master_key), signature
            ):
                raise self._fail("the signature of the master key is not valid")
        self._finish(master_key, HandshakeState.KEY_ACCEPTED)


def _report(progress: ProgressCallback | None, text: str) -> None:
    if progress is not None:
        progress(text)


def _receive(connection: Connection, expected_type: str) -> Payload:
    message = connection.receive_message()
    if message.type != expected_type:
        raise MasterKeyExchangeError("unexpected message in the master key exchange")
    return message.payload


def initiate_master_key_exchange(
    connection: Connection,
    own_private_key: RSAPrivateKey,
    own_certificate: x509.Certificate,
    peer_certificate: x509.Certificate,
    ca_certificate: x509.Certificate,
    own_id: str,
    peer_id: str,
    progress: ProgressCallback | None = None,
) -> MasterKeyResult:
    """Client A: run messages 1 to 4 on a connection that finished the certificate exchange.

    On success the connection stays open for the caller. After any failure it is closed.
    """
    handshake = None
    try:
        handshake = MasterKeyInitiator(
            own_private_key, own_certificate, peer_certificate, ca_certificate, own_id, peer_id
        )
        _report(progress, "Master key exchange started")
        connection.send_message(MASTER_KEY_MESSAGE_1, handshake.create_message_1())
        message_3 = handshake.handle_message_2(_receive(connection, MASTER_KEY_MESSAGE_2))
        _report(progress, "Nonce challenge verified")
        connection.send_message(MASTER_KEY_MESSAGE_3, message_3)
        connection.send_message(MASTER_KEY_MESSAGE_4, handshake.create_message_4())
        _report(progress, "Master key sent")
        return MasterKeyResult(handshake.master_key, handshake.state, handshake.handshake_context)
    except (ProtocolError, CertificateError, CryptoError, NetworkError):
        if handshake is not None:
            handshake.abort()
        connection.close()
        raise


def respond_to_master_key_exchange(
    connection: Connection,
    own_private_key: RSAPrivateKey,
    own_certificate: x509.Certificate,
    peer_certificate: x509.Certificate,
    ca_certificate: x509.Certificate,
    own_id: str,
    peer_id: str,
    progress: ProgressCallback | None = None,
) -> MasterKeyResult:
    """Client B: run messages 1 to 4 on a connection that finished the certificate exchange.

    On success the connection stays open for the caller. After any failure it is closed.
    """
    handshake = None
    try:
        handshake = MasterKeyResponder(
            own_private_key, own_certificate, peer_certificate, ca_certificate, own_id, peer_id
        )
        _report(progress, "Master key exchange started")
        message_2 = handshake.handle_message_1(_receive(connection, MASTER_KEY_MESSAGE_1))
        connection.send_message(MASTER_KEY_MESSAGE_2, message_2)
        handshake.handle_message_3(_receive(connection, MASTER_KEY_MESSAGE_3))
        _report(progress, "Nonce challenge verified")
        handshake.handle_message_4(_receive(connection, MASTER_KEY_MESSAGE_4))
        _report(progress, "Master key signature verified")
        _report(progress, "Master key accepted")
        return MasterKeyResult(handshake.master_key, handshake.state, handshake.handshake_context)
    except (ProtocolError, CertificateError, CryptoError, NetworkError):
        if handshake is not None:
            handshake.abort()
        connection.close()
        raise
