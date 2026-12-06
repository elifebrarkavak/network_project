"""The secure messaging channel, tested in memory on a connected socket pair.

`seal` builds messages from the documented format (so the tests also check that format) and the
tests send them as another party, a replaying or a forging attacker, would.
"""

import base64
import os
import socket
import threading
import time

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from core.crypto.randomness import generate_symmetric_key
from core.networking.connection import Connection
from core.protocols import secure_messaging
from core.protocols.encoding import encode_fields
from core.protocols.exceptions import SecureMessagingError
from core.protocols.master_key_exchange import HandshakeState, MasterKeyResult
from core.protocols.secure_messaging import (
    APPLICATION_IDENTIFIER,
    MAX_MESSAGE_BYTES,
    SECURE_MESSAGE,
    SECURE_SESSION_READY,
    ChannelState,
    Ended,
    Incoming,
    InvalidMessageText,
    SecureChannel,
    derive_application_keys,
)
from core.protocols.session_key_exchange import EstablishedKeys, SessionKeyResult, SessionKeyState

SECRET_TEXT = "the secret meeting is at noon"  # noqa: S105  (a test message, not a password)
SECRET_BYTES = SECRET_TEXT.encode()
READY_TEXT = b"secure-session-ready"
TURKISH = "Merhaba dünya! Şişli'de çay içelim mi? ığüşöç İĞÜŞÖÇ 👍"


class World:
    """Two channels (A and B) on one socket pair, with the secrets that a test needs to forge."""

    def __init__(self, session_key=None, context=None, timeout=5.0):
        self.ks = session_key or generate_symmetric_key()
        self.km = generate_symmetric_key()
        self.context = context or os.urandom(32)
        a_sock, b_sock = socket.socketpair()
        self.conn_a, self.conn_b = Connection(a_sock, timeout), Connection(b_sock, timeout)
        self.ended = []
        self.a = SecureChannel(
            self.conn_a,
            self.keys(True),
            "client-a",
            "client-b",
            initiator=True,
            on_end=lambda: self.ended.append("a"),
        )
        self.b = SecureChannel(
            self.conn_b,
            self.keys(False),
            "client-b",
            "client-a",
            initiator=False,
            on_end=lambda: self.ended.append("b"),
        )
        self.key_ab, self.key_ba = derive_application_keys(
            self.ks, self.context, b"client-a", b"client-b"
        )

    def keys(self, initiator):
        master_state = HandshakeState.KEY_SENT if initiator else HandshakeState.KEY_ACCEPTED
        session_state = (
            SessionKeyState.CONFIRMATION_SENT if initiator else SessionKeyState.KEY_ACCEPTED
        )
        return EstablishedKeys(
            MasterKeyResult(self.km, master_state, self.context),
            SessionKeyResult(self.ks, session_state),
        )

    def make_ready(self):
        self.b.announce_ready()
        self.a.await_ready()
        return self

    def close(self):
        for channel in (self.a, self.b):
            channel.close()


def seal(world, key, sender, recipient, message_type, sequence, plaintext, nonce=None, aad=None):
    """A message sealed by hand, with the associated data of the documented format.

    `aad` replaces fields of the associated data (identifier, version, context, sender, recipient,
    type, sequence) to build messages that the receiver must reject."""
    fields = {
        "identifier": APPLICATION_IDENTIFIER,
        "version": bytes([1]),
        "context": world.context,
        "sender": sender,
        "recipient": recipient,
        "type": message_type.encode(),
        "sequence": sequence.to_bytes(8, "big"),
    }
    nonce = nonce or os.urandom(12)
    fields.update(aad or {})
    return nonce + AESGCM(key).encrypt(nonce, plaintext, encode_fields(*fields.values()))


def send_raw(connection, message_type, sequence, sealed, **extra):
    payload = {"sequence": sequence, "ciphertext": base64.b64encode(sealed).decode(), **extra}
    connection.send_message(message_type, payload)


@pytest.fixture
def world():
    world = World()
    yield world
    world.close()


@pytest.fixture
def ready(world):
    return world.make_ready()


def assert_rejected(world, channel, error):
    assert error.value.kind == "rejected"
    assert channel.state is ChannelState.FAILED
    assert (world.conn_a if channel is world.a else world.conn_b).closed
    assert SECRET_TEXT not in str(error.value)


# --- keys ---------------------------------------------------------------------------------------


def test_the_application_keys_are_derived_per_direction_and_not_the_session_key():
    ks, context = generate_symmetric_key(), os.urandom(32)

    key_ab, key_ba = derive_application_keys(ks, context, b"client-a", b"client-b")

    assert len(key_ab) == len(key_ba) == 32
    assert len({key_ab, key_ba, ks}) == 3
    assert (key_ab, key_ba) == derive_application_keys(ks, context, b"client-a", b"client-b")
    for changed in (
        derive_application_keys(generate_symmetric_key(), context, b"client-a", b"client-b"),
        derive_application_keys(ks, os.urandom(32), b"client-a", b"client-b"),
        derive_application_keys(ks, context, b"client-a", b"client-c"),
        derive_application_keys(ks, context, b"client-x", b"client-b"),
    ):
        assert key_ab not in changed and key_ba not in changed


def test_both_channels_hold_the_same_two_keys_in_opposite_roles(world):
    assert world.a._send_key == world.b._receive_key == world.key_ab
    assert world.a._receive_key == world.b._send_key == world.key_ba
    assert world.key_ab != world.key_ba


@pytest.mark.parametrize(
    "case", ["no-session-key", "initiator-with-responder-keys", "same-identity"]
)
def test_a_channel_needs_the_keys_of_a_finished_session_key_handshake(world, case):
    keys, initiator, own, peer = world.keys(True), True, "client-a", "client-b"
    if case == "no-session-key":
        keys = EstablishedKeys(keys.master_key, None)
    elif case == "initiator-with-responder-keys":
        keys = world.keys(False)
    else:
        peer = own

    with pytest.raises(SecureMessagingError, match="finished Session Key handshake"):
        SecureChannel(world.conn_a, keys, own, peer, initiator=initiator)


# --- the session ----------------------------------------------------------------------------------


def test_messages_flow_in_both_directions_with_text_of_every_kind(world):
    world.b.announce_ready()
    assert world.b.ready and not world.a.ready  # B is ready after sending, A after verifying
    world.a.await_ready()
    assert world.a.ready

    sequences_a = [world.a.send_text(text) for text in (SECRET_TEXT, TURKISH, "x" * 4096)]
    sequences_b = [world.b.send_text(TURKISH)]
    received_by_b = [world.b.receive_next() for _ in range(3)]
    received_by_a = world.a.receive_next()

    assert [item.text for item in received_by_b] == [SECRET_TEXT, TURKISH, "x" * 4096]
    assert received_by_a.text == TURKISH
    assert sequences_a == [0, 1, 2]  # A's own direction starts at 0
    assert sequences_b == [1]  # B's direction used sequence 0 for the ready message
    assert (received_by_b[0].sequence, received_by_a.sequence) == (0, 1)


def test_the_ready_message_is_needed_and_sent_once(world):
    with pytest.raises(SecureMessagingError, match="not ready"):
        world.a.send_text("too early")
    with pytest.raises(SecureMessagingError, match="not ready"):
        world.b.send_text("too early")
    with pytest.raises(SecureMessagingError, match="by the responder"):
        world.a.announce_ready()
    world.make_ready()
    with pytest.raises(SecureMessagingError, match="once"):
        world.b.announce_ready()
    with pytest.raises(SecureMessagingError, match="once"):
        world.a.await_ready()


def test_the_wire_carries_no_plaintext_and_no_key(world):
    raw = world.conn_b._sock  # the end of B, read without any parsing
    world.make_ready()
    world.a.send_text(SECRET_TEXT)
    world.a.send_text(TURKISH)

    time.sleep(0.1)
    wire = raw.recv(65536)

    assert len(wire) > 100
    for secret in (SECRET_TEXT, TURKISH, "secret", "noon"):
        assert secret.encode() not in wire
    for key in (world.ks, world.km, world.key_ab, world.key_ba):
        assert key not in wire and base64.b64encode(key) not in wire
    world.b._connection.close()


@pytest.mark.parametrize(
    "text, reason",
    [
        ("", "empty"),
        ("   \n\t", "empty"),
        ("x" * (MAX_MESSAGE_BYTES + 1), "at most"),
        ("é" * (MAX_MESSAGE_BYTES // 2 + 1), "at most"),  # 2 bytes each in UTF-8
        (b"bytes", "must be text"),
        (None, "must be text"),
        ("lone surrogate \ud800", "cannot be sent"),
    ],
)
def test_invalid_text_is_rejected_and_the_session_goes_on(ready, text, reason):
    with pytest.raises(InvalidMessageText, match=reason):
        ready.a.send_text(text)

    assert ready.a.ready
    ready.a.send_text("still works")
    assert ready.b.receive_next() == Incoming(0, "still works")


def test_a_message_of_exactly_the_limit_is_accepted(ready):
    ready.a.send_text("é" * (MAX_MESSAGE_BYTES // 2))

    assert len(ready.b.receive_next().text.encode()) == MAX_MESSAGE_BYTES


def test_texts_are_not_part_of_the_repr_of_events():
    assert "secret" not in repr(Incoming(3, "secret text"))
    assert "closed" in repr(Ended("the peer closed the session", "closed"))


# --- messages that must be rejected ---------------------------------------------------------------


def corrupt(sealed, index):
    data = bytearray(sealed)
    data[index] ^= 1
    return bytes(data)


def valid_from_b(world, plaintext=SECRET_BYTES, sequence=1, nonce=None, aad=None):
    return seal(
        world,
        world.key_ba,
        b"client-b",
        b"client-a",
        SECURE_MESSAGE,
        sequence,
        plaintext,
        nonce,
        aad,
    )


FORGERIES = {
    "wrong-key": lambda w: (
        valid_from_b(w)
        if False
        else seal(w, generate_symmetric_key(), b"client-b", b"client-a", SECURE_MESSAGE, 1, b"x")
    ),
    "key-of-the-other-direction": lambda w: seal(
        w, w.key_ab, b"client-b", b"client-a", SECURE_MESSAGE, 1, SECRET_TEXT.encode()
    ),
    "session-key-itself": lambda w: seal(
        w, w.ks, b"client-b", b"client-a", SECURE_MESSAGE, 1, SECRET_TEXT.encode()
    ),
    "changed-nonce": lambda w: corrupt(valid_from_b(w), 3),
    "changed-ciphertext": lambda w: corrupt(valid_from_b(w), 20),
    "changed-tag": lambda w: corrupt(valid_from_b(w), -1),
    "wrong-sender": lambda w: valid_from_b(w, aad={"sender": b"client-x"}),
    "wrong-recipient": lambda w: valid_from_b(w, aad={"recipient": b"client-x"}),
    "wrong-message-type": lambda w: valid_from_b(w, aad={"type": b"SECURE_SESSION_READY"}),
    "wrong-context": lambda w: valid_from_b(w, aad={"context": os.urandom(32)}),
    "wrong-version": lambda w: valid_from_b(w, aad={"version": bytes([2])}),
    "wrong-application": lambda w: valid_from_b(w, aad={"identifier": b"NETSEC-MASTER-KEY"}),
    "wrong-sequence-in-aad": lambda w: valid_from_b(w, aad={"sequence": (2).to_bytes(8, "big")}),
    "reflected-message-of-a": lambda w: seal(
        w, w.key_ab, b"client-a", b"client-b", SECURE_MESSAGE, 1, SECRET_TEXT.encode()
    ),
    "invalid-utf8": lambda w: valid_from_b(w, plaintext=b"\xff\xfe\xfd"),
    "blank-text": lambda w: valid_from_b(w, plaintext=b"   "),
    "oversize-text": lambda w: valid_from_b(w, plaintext=b"x" * (MAX_MESSAGE_BYTES + 1)),
    "too-short": lambda w: os.urandom(20),
    "empty": lambda w: b"",
}


@pytest.mark.parametrize("name", FORGERIES)
def test_a_forged_or_changed_message_ends_the_session(ready, name):
    send_raw(ready.conn_b, SECURE_MESSAGE, 1, FORGERIES[name](ready))

    with pytest.raises(SecureMessagingError) as error:
        ready.a.receive_next()

    assert_rejected(ready, ready.a, error)
    assert ready.ended == ["a"]


@pytest.mark.parametrize(
    "sequence",
    [0, 2, 99, -1, 1.0, "1", True, None, 2**70],
    ids=[
        "replayed",
        "skipped-one",
        "far-ahead",
        "negative",
        "float",
        "text",
        "boolean",
        "none",
        "huge",
    ],
)
def test_a_wrong_sequence_number_ends_the_session(ready, sequence):
    send_raw(ready.conn_b, SECURE_MESSAGE, sequence, valid_from_b(ready))

    with pytest.raises(SecureMessagingError) as error:
        ready.a.receive_next()

    assert_rejected(ready, ready.a, error)


def test_a_replayed_message_is_rejected(ready):
    ready.b.send_text(SECRET_TEXT)
    first = ready.a.receive_next()
    assert first == Incoming(1, SECRET_TEXT)

    send_raw(ready.conn_b, SECURE_MESSAGE, 1, valid_from_b(ready))  # the same sequence again
    with pytest.raises(SecureMessagingError) as error:
        ready.a.receive_next()

    assert_rejected(ready, ready.a, error)


def test_a_repeated_nonce_is_rejected_even_with_a_new_sequence_number(ready):
    nonce = os.urandom(12)
    send_raw(ready.conn_b, SECURE_MESSAGE, 1, valid_from_b(ready, nonce=nonce))
    assert ready.a.receive_next().text == SECRET_TEXT
    send_raw(ready.conn_b, SECURE_MESSAGE, 2, valid_from_b(ready, sequence=2, nonce=nonce))

    with pytest.raises(SecureMessagingError, match="nonce") as error:
        ready.a.receive_next()

    assert_rejected(ready, ready.a, error)


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"sequence": 1},
        {"ciphertext": "AAAA"},
        {"sequence": 1, "ciphertext": "AAAA", "extra": 1},
        {"sequence": 1, "ciphertext": "***"},
        {"sequence": 1, "ciphertext": 7},
        {"sequence": 1, "ciphertext": ""},
        {"sequence": 1, "ciphertext": "AAA"},
    ],
)
def test_missing_extra_or_malformed_fields_end_the_session(ready, fields):
    ready.conn_b.send_message(SECURE_MESSAGE, fields)

    with pytest.raises(SecureMessagingError) as error:
        ready.a.receive_next()

    assert_rejected(ready, ready.a, error)


@pytest.mark.parametrize("message_type", [SECURE_SESSION_READY, "PING", "SECURE_OTHER"])
def test_an_unexpected_message_type_ends_the_session(ready, message_type):
    send_raw(ready.conn_b, message_type, 1, valid_from_b(ready))

    with pytest.raises(SecureMessagingError) as error:
        ready.a.receive_next()

    assert_rejected(ready, ready.a, error)


def test_a_message_from_another_session_is_rejected(ready):
    other = World(context=ready.context)  # another Session Key, the same handshake context
    send_raw(
        ready.conn_b,
        SECURE_MESSAGE,
        1,
        seal(other, other.key_ba, b"client-b", b"client-a", SECURE_MESSAGE, 1, b"hello"),
    )

    with pytest.raises(SecureMessagingError) as error:
        ready.a.receive_next()

    assert_rejected(ready, ready.a, error)
    other.close()


def test_the_ready_message_of_another_session_is_rejected():
    first, second = World(), World()
    send_raw(
        second.conn_b,
        SECURE_SESSION_READY,
        0,
        seal(first, first.key_ba, b"client-b", b"client-a", SECURE_SESSION_READY, 0, READY_TEXT),
    )

    with pytest.raises(SecureMessagingError):
        second.a.await_ready()

    assert second.a.state is ChannelState.FAILED
    first.close()
    second.close()


def test_a_ready_message_with_the_wrong_text_is_rejected(world):
    send_raw(
        world.conn_b,
        SECURE_SESSION_READY,
        0,
        seal(world, world.key_ba, b"client-b", b"client-a", SECURE_SESSION_READY, 0, b"hello"),
    )

    with pytest.raises(SecureMessagingError):
        world.a.await_ready()

    assert world.a.state is ChannelState.FAILED


def test_nothing_can_be_sent_after_the_session_failed(ready):
    send_raw(ready.conn_b, SECURE_MESSAGE, 5, valid_from_b(ready))
    with pytest.raises(SecureMessagingError):
        ready.a.receive_next()

    with pytest.raises(SecureMessagingError):
        ready.a.send_text("after the failure")
    assert ready.a._send_key == b"" and ready.a._receive_key == b""  # the keys are dropped


# --- ending ---------------------------------------------------------------------------------------


def test_an_authenticated_close_ends_both_sides_cleanly(ready):
    ready.b.close()

    event = ready.a.receive_next()

    assert event == Ended("the peer closed the session", "closed")
    assert ready.a.state is ChannelState.CLOSED and ready.b.state is ChannelState.CLOSED
    with pytest.raises(SecureMessagingError):
        ready.a.send_text("too late")
    ready.a.close()  # repeating it changes nothing
    assert sorted(ready.ended) == ["a", "b"]


def test_a_lost_connection_ends_the_session_as_lost(ready):
    ready.conn_b._sock.shutdown(socket.SHUT_RDWR)  # no close message: the connection just breaks

    with pytest.raises(SecureMessagingError) as error:
        ready.a.receive_next()

    assert error.value.kind == "lost" and ready.a.state is ChannelState.FAILED


def test_closing_from_this_side_wakes_a_waiting_reader(ready):
    events = []
    reader = threading.Thread(target=lambda: ready.a.run(events.append))
    reader.start()
    time.sleep(0.2)

    ready.a.close()
    reader.join(5)

    assert not reader.is_alive()
    assert [event.kind for event in events] == ["closed"]


def test_a_quiet_session_is_not_an_error_but_a_slow_frame_is_still_limited():
    world = World(timeout=0.3).make_ready()
    events = []
    reader = threading.Thread(target=lambda: world.a.run(events.append))
    reader.start()

    time.sleep(1.0)  # three times the connection timeout without any message
    world.b.send_text("finally")
    deadline = time.monotonic() + 5
    while not events and time.monotonic() < deadline:
        time.sleep(0.01)
    world.close()
    reader.join(5)

    assert events[0] == Incoming(1, "finally")


# --- several threads and the nonce policy ---------------------------------------------------------


def test_concurrent_senders_use_each_sequence_number_and_nonce_once(ready):
    threads, per_thread = 8, 25
    sender = [
        threading.Thread(
            target=lambda n=n: [ready.a.send_text(f"{n}-{i}") for i in range(per_thread)]
        )
        for n in range(threads)
    ]
    for thread in sender:
        thread.start()
    received = [ready.b.receive_next() for _ in range(threads * per_thread)]
    for thread in sender:
        thread.join()

    assert [item.sequence for item in received] == list(range(threads * per_thread))
    assert len({item.text for item in received}) == threads * per_thread
    assert len(ready.a._send_nonces) == threads * per_thread


def test_a_repeated_nonce_is_drawn_again_before_sending(ready, monkeypatch):
    real, calls = secure_messaging.aes_gcm_encrypt, []

    def repeating(key, plaintext, aad):
        sealed = real(key, plaintext, aad)
        if len(calls) == 1:  # the second draw repeats the nonce of the first message
            sealed = calls[0][:12] + sealed[12:]
        calls.append(sealed)
        return sealed

    monkeypatch.setattr(secure_messaging, "aes_gcm_encrypt", repeating)
    ready.a.send_text("one")
    ready.a.send_text("two")

    assert len(calls) == 3  # the repeat was detected and replaced
    assert ready.b.receive_next().text == "one" and ready.b.receive_next().text == "two"
    assert len(ready.a._send_nonces) == 2


def test_a_session_ends_after_the_message_limit(ready, monkeypatch):
    monkeypatch.setattr(secure_messaging, "MAX_MESSAGES_PER_DIRECTION", 3)
    ready.a.send_text("one")
    ready.a.send_text("two")
    ready.a.send_text("three")

    with pytest.raises(SecureMessagingError, match="limit") as error:
        ready.a.send_text("four")

    assert error.value.kind == "closed"  # an orderly end, not a failure
    assert ready.a.state is ChannelState.CLOSED
    assert [ready.b.receive_next().text for _ in range(3)] == ["one", "two", "three"]
    assert ready.b.receive_next() == Ended("the peer closed the session", "closed")  # B was told


def test_the_reader_of_the_sender_reports_the_real_reason_for_the_end(ready, monkeypatch):
    monkeypatch.setattr(secure_messaging, "MAX_MESSAGES_PER_DIRECTION", 1)
    events = []
    reader = threading.Thread(target=lambda: ready.a.run(events.append))
    reader.start()
    ready.a.send_text("only one")

    with pytest.raises(SecureMessagingError, match="limit"):
        ready.a.send_text("one too many")
    reader.join(5)

    assert events == [Ended(secure_messaging.LIMIT_REACHED_TEXT, "closed")]


def test_a_peer_that_ignores_its_own_limit_is_rejected(ready, monkeypatch):
    monkeypatch.setattr(secure_messaging, "MAX_MESSAGES_PER_DIRECTION", 2)
    send_raw(ready.conn_b, SECURE_MESSAGE, 1, valid_from_b(ready, sequence=1))
    assert ready.a.receive_next().sequence == 1
    send_raw(ready.conn_b, SECURE_MESSAGE, 2, valid_from_b(ready, sequence=2))  # over the limit

    with pytest.raises(SecureMessagingError, match="limit") as error:
        ready.a.receive_next()

    assert_rejected(ready, ready.a, error)


def test_the_channel_does_not_show_its_keys_in_its_repr_or_in_errors(ready):
    texts = [repr(ready.a), repr(ready.b), repr(ready.keys(True)), repr(ready.keys(False))]
    with pytest.raises(SecureMessagingError) as error:
        send_raw(ready.conn_b, SECURE_MESSAGE, 9, valid_from_b(ready))
        ready.a.receive_next()
    texts.append(str(error.value))

    for key in (ready.ks, ready.km, ready.key_ab, ready.key_ba, ready.context):
        for text in texts:
            assert repr(key) not in text and key.hex() not in text
            assert base64.b64encode(key).decode() not in text
