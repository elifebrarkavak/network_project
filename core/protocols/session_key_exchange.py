"""Protocol 3: Client B (responder) sends a Session Key Ks to Client A, protected by Km.

The order and the directions are the ones of the instructor's PDF (page 3).

    (1) A to B  IDA || N1                                   clear text, as in the PDF
    (2) B to A  E(Km, [Ks || IDA || IDB || f(N1) || N2])    AES-256-GCM under Km
    (3) A to B  E(Ks, f(N2))                                AES-256-GCM under Ks

f(N) = SHA-256(N) (a team decision, OQ-07). N1 and N2 are new 32-byte nonces. Ks is 32 new random
bytes chosen by B. It is independent of Km and Km is never used as Ks.

The fields of message 2 are length-prefixed (encoding.py). The AES-GCM associated data names the
protocol, the message and its direction, both identities, the digest of the Master Key handshake
(`MasterKeyResult.handshake_context`) and the nonces that both sides know when the message is sent:
N1 for message 2 (A does not know N2 before it decrypts message 2) and N1 and N2 for message 3.

The protocol starts only from the result of a finished Master Key handshake, on the same connection.
A verifies message 2, so A knows that B holds Km. B verifies message 3, so B knows that A holds Ks.
A cannot know that B accepted message 3 (there is no fourth message): A ends in CONFIRMATION_SENT.
Every handshake is a new object. After any failure its values are dropped and the connection is
closed. Python cannot guarantee that memory is wiped: values are only dropped.
"""

import enum
from contextlib import contextmanager
from dataclasses import dataclass, field

from core.certificates.validation import is_valid_subject_id
from core.crypto.aes import aes_gcm_decrypt, aes_gcm_encrypt
from core.crypto.constants import (
    PROTOCOL_NONCE_SIZE_BYTES,
    SHA256_DIGEST_SIZE_BYTES,
    SYMMETRIC_KEY_SIZE_BYTES,
)
from core.crypto.exceptions import CryptoError
from core.crypto.hashing import constant_time_equal, sha256_digest
from core.crypto.randomness import generate_nonce, generate_symmetric_key
from core.networking.connection import Connection
from core.networking.exceptions import MessageFormatError, NetworkError
from core.networking.messages import b64_decode, b64_encode
from core.protocols.encoding import decode_fields, encode_fields
from core.protocols.exceptions import ProtocolError, SessionKeyExchangeError
from core.protocols.master_key_exchange import (
    HandshakeState,
    MasterKeyResult,
    Payload,
    ProgressCallback,
)

SESSION_KEY_REQUEST = "SESSION_KEY_REQUEST"
SESSION_KEY_RESPONSE = "SESSION_KEY_RESPONSE"
SESSION_KEY_CONFIRMATION = "SESSION_KEY_CONFIRMATION"

PROTOCOL_IDENTIFIER = b"NETSEC-SESSION-KEY"
PROTOCOL_VERSION = 1
RESPONSE_MESSAGE = b"message-2"
CONFIRMATION_MESSAGE = b"message-3"
RESPONDER_TO_INITIATOR = b"B-to-A"
INITIATOR_TO_RESPONDER = b"A-to-B"

INITIATOR_ID_FIELD = "initiator_id"
NONCE_FIELD = "nonce"
CIPHERTEXT_FIELD = "ciphertext"
RESPONSE_FIELD_COUNT = 5


class SessionKeyState(enum.Enum):
    """READY is the start. FAILED is the end after any error. The others belong to one role."""

    READY = "READY"
    # Initiator (Client A)
    REQUEST_SENT = "REQUEST_SENT"
    KEY_RECEIVED = "KEY_RECEIVED"  # A verified message 2: B holds Km, A accepted Ks.
    CONFIRMATION_SENT = (
        "CONFIRMATION_SENT"  # A sent message 3. This does not prove that B accepted.
    )
    # Responder (Client B)
    KEY_SENT = "KEY_SENT"  # B sent message 2 and waits for the proof that A holds Ks.
    KEY_ACCEPTED = "KEY_ACCEPTED"  # B verified message 3: A holds Ks.
    FAILED = "FAILED"


@dataclass(frozen=True)
class SessionKeyResult:
    """The outcome of one handshake. `state` is CONFIRMATION_SENT for A and KEY_ACCEPTED for B."""

    session_key: bytes = field(repr=False)
    state: SessionKeyState


@dataclass(frozen=True)
class EstablishedKeys:
    """The keys of ONE connection. Km and Ks always come from the same connection.

    `session_key` is None while only the Master Key protocol has finished.
    """

    master_key: MasterKeyResult
    session_key: SessionKeyResult | None = None


def nonce_function(nonce: bytes) -> bytes:
    """f(N) = SHA-256(N), 32 bytes (OQ-07)."""
    return sha256_digest(nonce)


def _decode_ciphertext(payload: Payload) -> bytes:
    if set(payload) != {CIPHERTEXT_FIELD}:
        raise MessageFormatError("a message field is missing or unexpected")
    return b64_decode(payload[CIPHERTEXT_FIELD])


def _has_size(value: object, size: int) -> bool:
    return isinstance(value, bytes) and len(value) == size


class _Handshake:
    """What both roles share: Km, the identities, the handshake context and the nonces."""

    _IS_INITIATOR: bool
    _REQUIRED_MASTER_KEY_STATE: HandshakeState

    def __init__(self, master_key_result: MasterKeyResult, own_id: str, peer_id: str) -> None:
        if (
            not isinstance(master_key_result, MasterKeyResult)
            or master_key_result.state is not self._REQUIRED_MASTER_KEY_STATE
            or not _has_size(master_key_result.master_key, SYMMETRIC_KEY_SIZE_BYTES)
            or not _has_size(master_key_result.handshake_context, SHA256_DIGEST_SIZE_BYTES)
        ):
            raise SessionKeyExchangeError(
                "the session key protocol needs the result of a finished master key handshake"
            )
        if not is_valid_subject_id(own_id) or not is_valid_subject_id(peer_id):
            raise SessionKeyExchangeError("the client IDs are not valid")
        self._master_key = master_key_result.master_key
        self._context = master_key_result.handshake_context
        self._own_id = own_id.encode("ascii")
        self._peer_id = peer_id.encode("ascii")
        self._parties = (
            (self._own_id, self._peer_id) if self._IS_INITIATOR else (self._peer_id, self._own_id)
        )
        self._state = SessionKeyState.READY
        self._n1: bytes | None = None
        self._n2: bytes | None = None
        self._session_key: bytes | None = None

    @property
    def state(self) -> SessionKeyState:
        return self._state

    @property
    def session_key(self) -> bytes | None:
        """Ks, only at the end of a handshake (A: confirmation sent, B: accepted)."""
        if self._state in (SessionKeyState.CONFIRMATION_SENT, SessionKeyState.KEY_ACCEPTED):
            return self._session_key
        return None

    def abort(self) -> None:
        """End the handshake and drop its nonces and key."""
        self._state = SessionKeyState.FAILED
        self._n1 = self._n2 = self._session_key = None

    def _fail(self, reason: str) -> SessionKeyExchangeError:
        self.abort()
        return SessionKeyExchangeError(reason)

    def _expect(self, state: SessionKeyState) -> None:
        if self._state is not state:
            raise self._fail("a session key message arrived out of order or twice")

    @contextmanager
    def _guard(self, number: int):
        """Turn any cryptographic or format error into one protocol failure (no details)."""
        try:
            yield
        except (CryptoError, MessageFormatError):
            raise self._fail(f"session key message {number} is not valid") from None

    def _associated_data(self, message: bytes, direction: bytes, *nonces: bytes) -> bytes:
        initiator_id, responder_id = self._parties
        return encode_fields(
            PROTOCOL_IDENTIFIER,
            bytes([PROTOCOL_VERSION]),
            message,
            direction,
            initiator_id,
            responder_id,
            self._context,
            *nonces,
        )


class SessionKeyInitiator(_Handshake):
    """Client A. States: READY, REQUEST_SENT, KEY_RECEIVED, CONFIRMATION_SENT (or FAILED)."""

    _IS_INITIATOR = True
    _REQUIRED_MASTER_KEY_STATE = HandshakeState.KEY_SENT

    def create_message_1(self) -> Payload:
        self._expect(SessionKeyState.READY)
        self._n1 = generate_nonce()
        self._state = SessionKeyState.REQUEST_SENT
        return {INITIATOR_ID_FIELD: self._own_id.decode("ascii"), NONCE_FIELD: b64_encode(self._n1)}

    def handle_message_2(self, payload: Payload) -> None:
        """Accept Ks only if the tag, the context, both identities and f(N1) are valid."""
        self._expect(SessionKeyState.REQUEST_SENT)
        with self._guard(2):
            ciphertext = _decode_ciphertext(payload)
            plaintext = aes_gcm_decrypt(
                self._master_key,
                ciphertext,
                self._associated_data(RESPONSE_MESSAGE, RESPONDER_TO_INITIATOR, self._n1),
            )
            session_key, initiator_id, responder_id, f_n1, n2 = decode_fields(
                plaintext, RESPONSE_FIELD_COUNT
            )
            if not (
                _has_size(session_key, SYMMETRIC_KEY_SIZE_BYTES)
                and _has_size(f_n1, SHA256_DIGEST_SIZE_BYTES)
                and _has_size(n2, PROTOCOL_NONCE_SIZE_BYTES)
            ):
                raise self._fail("session key message 2 has an invalid size")
            if not constant_time_equal(initiator_id, self._own_id):
                raise self._fail("the initiator identity in message 2 is not the own identity")
            if not constant_time_equal(responder_id, self._peer_id):
                raise self._fail("the responder identity in message 2 is not the expected one")
            if not constant_time_equal(f_n1, nonce_function(self._n1)):
                raise self._fail("f(N1) in message 2 does not match the nonce that was sent")
            if constant_time_equal(session_key, self._master_key):
                raise self._fail("the session key must not be the master key")
        self._session_key, self._n2 = session_key, n2
        self._state = SessionKeyState.KEY_RECEIVED

    def create_message_3(self) -> Payload:
        """Prove that A holds Ks: return E(Ks, f(N2))."""
        self._expect(SessionKeyState.KEY_RECEIVED)
        with self._guard(3):
            ciphertext = aes_gcm_encrypt(
                self._session_key,
                nonce_function(self._n2),
                self._associated_data(
                    CONFIRMATION_MESSAGE, INITIATOR_TO_RESPONDER, self._n1, self._n2
                ),
            )
        self._n1 = self._n2 = None
        self._state = SessionKeyState.CONFIRMATION_SENT
        return {CIPHERTEXT_FIELD: b64_encode(ciphertext)}


class SessionKeyResponder(_Handshake):
    """Client B. States: READY, KEY_SENT, KEY_ACCEPTED (or FAILED)."""

    _IS_INITIATOR = False
    _REQUIRED_MASTER_KEY_STATE = HandshakeState.KEY_ACCEPTED

    def handle_message_1(self, payload: Payload) -> Payload:
        """Check the identity of A and N1, then choose Ks and N2 and return message 2."""
        self._expect(SessionKeyState.READY)
        with self._guard(1):
            if set(payload) != {INITIATOR_ID_FIELD, NONCE_FIELD}:
                raise MessageFormatError("a message field is missing or unexpected")
            initiator_id = payload[INITIATOR_ID_FIELD]
            if not is_valid_subject_id(initiator_id) or not constant_time_equal(
                initiator_id.encode("ascii"), self._peer_id
            ):
                raise self._fail("the initiator identity in message 1 is not the expected one")
            n1 = b64_decode(payload[NONCE_FIELD])
            if len(n1) != PROTOCOL_NONCE_SIZE_BYTES:
                raise self._fail("the nonce N1 in message 1 has an invalid size")
            n2, session_key = generate_nonce(), generate_symmetric_key()
            plaintext = encode_fields(
                session_key, self._peer_id, self._own_id, nonce_function(n1), n2
            )
            ciphertext = aes_gcm_encrypt(
                self._master_key,
                plaintext,
                self._associated_data(RESPONSE_MESSAGE, RESPONDER_TO_INITIATOR, n1),
            )
        self._n1, self._n2, self._session_key = n1, n2, session_key
        self._state = SessionKeyState.KEY_SENT
        return {CIPHERTEXT_FIELD: b64_encode(ciphertext)}

    def handle_message_3(self, payload: Payload) -> None:
        """A used Ks: the decrypted value must be f(N2). Only then is Ks accepted."""
        self._expect(SessionKeyState.KEY_SENT)
        with self._guard(3):
            value = aes_gcm_decrypt(
                self._session_key,
                _decode_ciphertext(payload),
                self._associated_data(
                    CONFIRMATION_MESSAGE, INITIATOR_TO_RESPONDER, self._n1, self._n2
                ),
            )
            if not constant_time_equal(value, nonce_function(self._n2)):
                raise self._fail("the confirmation value is not f(N2)")
        self._n1 = self._n2 = None
        self._state = SessionKeyState.KEY_ACCEPTED


def _report(progress: ProgressCallback | None, text: str) -> None:
    if progress is not None:
        progress(text)


def _receive(connection: Connection, expected_type: str) -> Payload:
    message = connection.receive_message()
    if message.type != expected_type:
        raise SessionKeyExchangeError("unexpected message in the session key exchange")
    return message.payload


def initiate_session_key_exchange(
    connection: Connection,
    master_key_result: MasterKeyResult,
    own_id: str,
    peer_id: str,
    progress: ProgressCallback | None = None,
) -> SessionKeyResult:
    """Client A: run messages 1 to 3 on the connection of the finished Master Key handshake.

    On success the connection stays open for the caller. After any failure it is closed.
    """
    handshake = None
    try:
        handshake = SessionKeyInitiator(master_key_result, own_id, peer_id)
        _report(progress, "Session key exchange started")
        connection.send_message(SESSION_KEY_REQUEST, handshake.create_message_1())
        handshake.handle_message_2(_receive(connection, SESSION_KEY_RESPONSE))
        _report(progress, "Master key possession verified")
        _report(progress, "Session key received")
        connection.send_message(SESSION_KEY_CONFIRMATION, handshake.create_message_3())
        _report(progress, "Session key confirmation sent")
        return SessionKeyResult(handshake.session_key, handshake.state)
    except (ProtocolError, CryptoError, NetworkError):
        if handshake is not None:
            handshake.abort()
        connection.close()
        raise


def respond_to_session_key_exchange(
    connection: Connection,
    master_key_result: MasterKeyResult,
    own_id: str,
    peer_id: str,
    progress: ProgressCallback | None = None,
) -> SessionKeyResult:
    """Client B: run messages 1 to 3 on the connection of the finished Master Key handshake.

    On success the connection stays open for the caller. After any failure it is closed.
    """
    handshake = None
    try:
        handshake = SessionKeyResponder(master_key_result, own_id, peer_id)
        message_2 = handshake.handle_message_1(_receive(connection, SESSION_KEY_REQUEST))
        _report(progress, "Session key exchange started")
        connection.send_message(SESSION_KEY_RESPONSE, message_2)
        _report(progress, "Session key sent")
        handshake.handle_message_3(_receive(connection, SESSION_KEY_CONFIRMATION))
        _report(progress, "Session key confirmation verified")
        _report(progress, "Session key accepted")
        return SessionKeyResult(handshake.session_key, handshake.state)
    except (ProtocolError, CryptoError, NetworkError):
        if handshake is not None:
            handshake.abort()
        connection.close()
        raise
