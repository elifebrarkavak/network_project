"""Encrypted text messages between Client A and Client B (an extension, not in the PDF).

It starts after the three protocols of the PDF have finished on the same connection and does not
change them. Their messages, order and directions stay as they are.

Keys. The Session Key Ks is never used to encrypt messages directly. Two application keys are
derived with HKDF-SHA256, one for each direction (A to B and B to A). The salt is the digest of the
verified Master Key handshake (`MasterKeyResult.handshake_context`), the info names the application,
the version, the purpose, the direction and both identities.

Messages (JSON envelope, AES-256-GCM, strict Base64):
    SECURE_SESSION_READY  B to A, sequence 0. B accepted Ks, so A learns that B accepted it.
    SECURE_MESSAGE        either direction. UTF-8 text, 1 to 4096 bytes.
    SECURE_SESSION_CLOSE  either direction. An authenticated end of the session.
Each message is {"sequence": n, "ciphertext": Base64(nonce || ciphertext || tag)}. The associated
data binds the application, the version, the session context, sender, recipient, message type and
sequence number. Every direction has its own counter that starts at 0. A message with another
sequence number, type, sender, key or session fails authentication or is rejected.

Nonce policy. Every message gets a new random 96-bit nonce from `aes_gcm_encrypt`. The sender
remembers the nonces it used with a key and draws again on a repeat; the receiver rejects a nonce it
has seen. A direction ends after MAX_MESSAGES_PER_DIRECTION messages, far below any nonce risk.

After an invalid message, a failed authentication or a lost connection the session ends, the
connection is closed and the keys are dropped. Message text is never put into an error or a log by
this module. Python cannot guarantee that memory is wiped: keys are only dropped.
"""

import enum
import threading
from collections.abc import Callable
from dataclasses import dataclass, field

from core.crypto.aes import aes_gcm_decrypt, aes_gcm_encrypt
from core.crypto.constants import (
    AES_GCM_NONCE_SIZE_BYTES,
    AES_GCM_TAG_SIZE_BYTES,
    SHA256_DIGEST_SIZE_BYTES,
)
from core.crypto.exceptions import CryptoError
from core.crypto.hashing import constant_time_equal
from core.crypto.kdf import hkdf_sha256
from core.networking.connection import Connection
from core.networking.exceptions import MessageFormatError, NetworkError
from core.networking.messages import b64_decode, b64_encode
from core.protocols.encoding import encode_fields
from core.protocols.exceptions import SecureMessagingError
from core.protocols.master_key_exchange import HandshakeState
from core.protocols.session_key_exchange import EstablishedKeys, SessionKeyState

SECURE_SESSION_READY = "SECURE_SESSION_READY"
SECURE_MESSAGE = "SECURE_MESSAGE"
SECURE_SESSION_CLOSE = "SECURE_SESSION_CLOSE"

APPLICATION_IDENTIFIER = b"NETSEC-SECURE-MESSAGING"
APPLICATION_VERSION = 1
KEY_PURPOSE = b"application-key"
A_TO_B = b"A-to-B"
B_TO_A = b"B-to-A"
READY_PLAINTEXT = b"secure-session-ready"
CLOSE_PLAINTEXT = b"secure-session-close"

MAX_MESSAGE_BYTES = 4096
MAX_MESSAGES_PER_DIRECTION = 10_000
LIMIT_REACHED_TEXT = "the message limit of this session is reached: start a new session"
MAX_NONCE_ATTEMPTS = 8
CLOSE_LOCK_WAIT_SECONDS = 1.0
SEQUENCE_BYTES = 8
SEQUENCE_FIELD = "sequence"
CIPHERTEXT_FIELD = "ciphertext"
_OVERHEAD_BYTES = AES_GCM_NONCE_SIZE_BYTES + AES_GCM_TAG_SIZE_BYTES
MIN_CIPHERTEXT_BYTES = _OVERHEAD_BYTES + 1
MAX_CIPHERTEXT_BYTES = _OVERHEAD_BYTES + MAX_MESSAGE_BYTES

KIND_REJECTED = "rejected"
KIND_LOST = "lost"
KIND_CLOSED = "closed"


class InvalidMessageText(ValueError):
    """The text cannot be sent (empty, too long, not text). The session stays open."""


class ChannelState(enum.Enum):
    NEW = "NEW"
    READY = "READY"
    CLOSED = "CLOSED"
    FAILED = "FAILED"


@dataclass(frozen=True)
class Incoming:
    """A message that was authenticated and decrypted. The text is not part of the repr."""

    sequence: int
    text: str = field(repr=False)


@dataclass(frozen=True)
class Ended:
    """The session ended. `kind` is "closed" (authenticated close), "lost" or "rejected"."""

    reason: str
    kind: str


def derive_application_keys(
    session_key: bytes, handshake_context: bytes, id_a: bytes, id_b: bytes
) -> tuple[bytes, bytes]:
    """Return (key A to B, key B to A). The two keys are independent of each other."""

    def derive(direction: bytes) -> bytes:
        info = encode_fields(
            APPLICATION_IDENTIFIER, bytes([APPLICATION_VERSION]), KEY_PURPOSE, direction, id_a, id_b
        )
        return hkdf_sha256(session_key, handshake_context, info)

    return derive(A_TO_B), derive(B_TO_A)


def validate_text(text: object) -> bytes:
    """Return the UTF-8 bytes of a message text, or raise InvalidMessageText."""
    if not isinstance(text, str):
        raise InvalidMessageText("A message must be text.")
    if not text.strip():
        raise InvalidMessageText("A message must not be empty.")
    try:
        encoded = text.encode("utf-8")
    except UnicodeEncodeError:
        raise InvalidMessageText("The message contains characters that cannot be sent.") from None
    if len(encoded) > MAX_MESSAGE_BYTES:
        raise InvalidMessageText(f"A message may have at most {MAX_MESSAGE_BYTES} bytes (UTF-8).")
    return encoded


class SecureChannel:
    """The secure session on one connection. Create it after the Session Key protocol.

    Client A: `await_ready()` (B's ready message proves that B accepted Ks), then send and receive.
    Client B: `announce_ready()`, then send and receive.
    `send_text` may be called from several threads. `receive_next` and `run` belong to one reader.
    `close` may be called from any thread. `on_end` is called once when the session has ended.
    """

    def __init__(
        self,
        connection: Connection,
        keys: EstablishedKeys,
        own_id: str,
        peer_id: str,
        *,
        initiator: bool,
        on_end: Callable[[], None] | None = None,
    ) -> None:
        master, session = keys.master_key, keys.session_key
        expected_master = HandshakeState.KEY_SENT if initiator else HandshakeState.KEY_ACCEPTED
        expected_session = (
            SessionKeyState.CONFIRMATION_SENT if initiator else SessionKeyState.KEY_ACCEPTED
        )
        if (
            session is None
            or master.state is not expected_master
            or session.state is not expected_session
            or len(master.handshake_context) != SHA256_DIGEST_SIZE_BYTES
            or own_id == peer_id
        ):
            raise SecureMessagingError("a secure session needs a finished Session Key handshake")
        ids = (own_id.encode("ascii"), peer_id.encode("ascii"))
        id_a, id_b = ids if initiator else ids[::-1]
        key_ab, key_ba = derive_application_keys(
            session.session_key, master.handshake_context, id_a, id_b
        )
        self._send_key, self._receive_key = (key_ab, key_ba) if initiator else (key_ba, key_ab)
        self._context = master.handshake_context
        self._own_id, self._peer_id = ids
        self._initiator = initiator
        self._connection = connection
        self._on_end = on_end
        self._state = ChannelState.NEW
        self._ended = False
        self._close_reason: str | None = None
        self._state_lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._send_sequence = self._receive_sequence = 0
        self._send_nonces: set[bytes] = set()
        self._receive_nonces: set[bytes] = set()

    @property
    def state(self) -> ChannelState:
        return self._state

    @property
    def ready(self) -> bool:
        return self._state is ChannelState.READY

    # --- starting the session ----------------------------------------------------------------

    def announce_ready(self) -> None:
        """Client B: send the authenticated ready message after it accepted the Session Key."""
        if self._initiator or self._state is not ChannelState.NEW:
            raise SecureMessagingError("the ready message is sent once, by the responder")
        with self._send_lock:
            self._send(SECURE_SESSION_READY, READY_PLAINTEXT)
        self._mark_ready()

    def await_ready(self) -> None:
        """Client A: wait for the ready message of B. Only then B is known to have accepted Ks."""
        if not self._initiator or self._state is not ChannelState.NEW:
            raise SecureMessagingError("the ready message is awaited once, by the initiator")
        self._receive_one(idle=False, allowed=(SECURE_SESSION_READY,))
        self._mark_ready()

    def _mark_ready(self) -> None:
        with self._state_lock:
            if self._state is ChannelState.NEW:
                self._state = ChannelState.READY

    # --- sending -----------------------------------------------------------------------------

    def send_text(self, text: str) -> int:
        """Encrypt and send a text message. Returns its sequence number.

        An invalid text raises InvalidMessageText and the session goes on. A failure of the
        connection ends the session.
        """
        encoded = validate_text(text)
        with self._send_lock:
            if self._state is not ChannelState.READY:
                raise SecureMessagingError("the secure session is not ready")
            if self._send_sequence < MAX_MESSAGES_PER_DIRECTION:
                return self._send(SECURE_MESSAGE, encoded)
        # The limit is reached. End the session in an orderly way, so the peer is told and both
        # sides see the real reason (a new session gets new keys and counters).
        self.close(LIMIT_REACHED_TEXT)
        raise SecureMessagingError(LIMIT_REACHED_TEXT, KIND_CLOSED)

    def _send(self, message_type: str, plaintext: bytes) -> int:
        """Encrypt and send under the send lock. The sequence number and the nonce are used up
        before the message leaves, so none of them can be used twice."""
        sequence = self._send_sequence
        self._send_sequence += 1
        try:
            ciphertext = self._seal(message_type, sequence, plaintext)
        except CryptoError:  # the session was ended by another thread and the keys are gone
            raise SecureMessagingError("the secure session has ended", KIND_CLOSED) from None
        payload = {SEQUENCE_FIELD: sequence, CIPHERTEXT_FIELD: b64_encode(ciphertext)}
        try:
            self._connection.send_message(message_type, payload)
        except NetworkError:
            raise self._fail("the connection was lost while sending", KIND_LOST) from None
        return sequence

    def _seal(self, message_type: str, sequence: int, plaintext: bytes) -> bytes:
        aad = self._associated_data(self._own_id, self._peer_id, message_type, sequence)
        for _ in range(MAX_NONCE_ATTEMPTS):
            sealed = aes_gcm_encrypt(self._send_key, plaintext, aad)
            nonce = sealed[:AES_GCM_NONCE_SIZE_BYTES]
            if nonce not in self._send_nonces:
                self._send_nonces.add(nonce)
                return sealed
        raise self._fail("no unused nonce could be drawn", KIND_REJECTED)

    def _associated_data(
        self, sender: bytes, recipient: bytes, message_type: str, sequence: int
    ) -> bytes:
        return encode_fields(
            APPLICATION_IDENTIFIER,
            bytes([APPLICATION_VERSION]),
            self._context,
            sender,
            recipient,
            message_type.encode("ascii"),
            sequence.to_bytes(SEQUENCE_BYTES, "big"),
        )

    # --- receiving ---------------------------------------------------------------------------

    def receive_next(self) -> Incoming | Ended:
        """Wait for the next authenticated message (or the end of the session)."""
        try:
            kind, plaintext = self._receive_one(
                idle=True, allowed=(SECURE_MESSAGE, SECURE_SESSION_CLOSE)
            )
        except SecureMessagingError:
            if self._state is ChannelState.CLOSED:  # closed from this side while waiting
                return Ended(self._close_reason or "the session was closed", KIND_CLOSED)
            raise
        if kind == SECURE_SESSION_CLOSE:
            self._finish(ChannelState.CLOSED)
            return Ended("the peer closed the session", KIND_CLOSED)
        return Incoming(self._receive_sequence - 1, plaintext.decode("utf-8"))

    def run(self, on_event: Callable[[Incoming | Ended], None]) -> None:
        """Deliver messages to `on_event` until the session ends. The end is an `Ended` event."""
        while True:
            try:
                event = self.receive_next()
            except SecureMessagingError as error:
                on_event(Ended(str(error), error.kind))
                return
            on_event(event)
            if isinstance(event, Ended):
                return

    def _receive_one(self, *, idle: bool, allowed: tuple[str, ...]) -> tuple[str, bytes]:
        try:
            message = self._connection.receive_message(idle=idle)
        except NetworkError:
            if self._state is ChannelState.CLOSED:
                raise SecureMessagingError("the session was closed", KIND_CLOSED) from None
            raise self._fail("the connection was lost", KIND_LOST) from None
        if self._state not in (ChannelState.NEW, ChannelState.READY):
            raise SecureMessagingError("the session has ended", KIND_CLOSED)
        try:
            return message.type, self._open(message.type, message.payload, allowed)
        except (CryptoError, MessageFormatError):
            raise self._fail("a secure message was not authentic or not valid") from None

    def _open(
        self, message_type: str, payload: dict[str, object], allowed: tuple[str, ...]
    ) -> bytes:
        if message_type not in allowed:
            raise self._fail("an unexpected secure message type arrived")
        if set(payload) != {SEQUENCE_FIELD, CIPHERTEXT_FIELD}:
            raise self._fail("a secure message has missing or unexpected fields")
        sequence = payload[SEQUENCE_FIELD]
        if type(sequence) is not int or sequence != self._receive_sequence:
            raise self._fail("a secure message is out of order, repeated or from another session")
        if message_type == SECURE_MESSAGE and sequence >= MAX_MESSAGES_PER_DIRECTION:
            raise self._fail("the peer exceeded the message limit of this session")
        sealed = b64_decode(payload[CIPHERTEXT_FIELD])
        if not MIN_CIPHERTEXT_BYTES <= len(sealed) <= MAX_CIPHERTEXT_BYTES:
            raise self._fail("a secure message has an invalid size")
        nonce = sealed[:AES_GCM_NONCE_SIZE_BYTES]
        if nonce in self._receive_nonces:
            raise self._fail("a nonce was used twice")
        plaintext = aes_gcm_decrypt(
            self._receive_key,
            sealed,
            self._associated_data(self._peer_id, self._own_id, message_type, sequence),
        )
        if message_type == SECURE_SESSION_READY and not constant_time_equal(
            plaintext, READY_PLAINTEXT
        ):
            raise self._fail("the ready message is not valid")
        if message_type == SECURE_SESSION_CLOSE and not constant_time_equal(
            plaintext, CLOSE_PLAINTEXT
        ):
            raise self._fail("the close message is not valid")
        if message_type == SECURE_MESSAGE:
            try:
                validate_text(plaintext.decode("utf-8"))
            except (UnicodeDecodeError, InvalidMessageText):
                raise self._fail("a secure message does not contain valid text") from None
        self._receive_nonces.add(nonce)
        self._receive_sequence += 1
        return plaintext

    # --- ending ------------------------------------------------------------------------------

    def close(self, reason: str | None = None) -> None:
        """End the session: tell the peer (authenticated), close the connection, drop the keys.

        `reason` is what the local reader reports in its `Ended` event."""
        with self._state_lock:
            if self._state in (ChannelState.CLOSED, ChannelState.FAILED):
                return
            was_ready = self._state is ChannelState.READY
            self._state = ChannelState.CLOSED
            self._close_reason = reason
        if was_ready and self._send_lock.acquire(timeout=CLOSE_LOCK_WAIT_SECONDS):
            try:
                self._send_closed_notice()
            finally:
                self._send_lock.release()
        self._finish(ChannelState.CLOSED)

    def _send_closed_notice(self) -> None:
        try:
            sequence = self._send_sequence
            self._send_sequence += 1
            sealed = self._seal(SECURE_SESSION_CLOSE, sequence, CLOSE_PLAINTEXT)
            self._connection.send_message(
                SECURE_SESSION_CLOSE,
                {SEQUENCE_FIELD: sequence, CIPHERTEXT_FIELD: b64_encode(sealed)},
            )
        except (NetworkError, SecureMessagingError):
            pass  # the session ends anyway

    def _fail(self, reason: str, kind: str = KIND_REJECTED) -> SecureMessagingError:
        self._finish(ChannelState.FAILED)
        return SecureMessagingError(reason, kind)

    def _finish(self, state: ChannelState) -> None:
        """Close the connection and drop the keys. `on_end` is called only once."""
        with self._state_lock:
            first = not self._ended
            self._ended = True
            if self._state not in (ChannelState.CLOSED, ChannelState.FAILED):
                self._state = state
        self._connection.close()
        self._send_key = self._receive_key = b""
        if first and self._on_end is not None:
            self._on_end()
