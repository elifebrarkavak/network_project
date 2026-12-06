"""Secure messaging through the two client windows, with real loopback TCP and the real backend."""

import threading

import pytest
from gui_lab import (
    all_texts,
    ca_fingerprint,
    click,
    establish,
    hex_values,
    stage_status,
    start_listening,
)

from apps.client_common.events import Stage
from core.networking.connection import Connection
from core.networking.constants import LOOPBACK_HOST
from core.networking.exceptions import NetworkError
from core.protocols.secure_messaging import MAX_MESSAGE_BYTES

TURKISH = "Merhaba dünya! Şişli'de çay içelim mi? ığüşöç İĞÜŞÖÇ 👍"
SECRET = "the secret meeting is at noon"  # noqa: S105  (a test message, not a password)


@pytest.fixture
def session(world, wait_for, free_port):
    """Both windows with a ready secure session: Client B listens, Client A connected."""
    a, b = world["a"], world["b"]
    start_listening(b, free_port(), wait_for)
    establish(a, b.peer_port_spin.value(), wait_for)
    wait_for(lambda: b.messaging.send_button.isEnabled(), "Client B's secure session")
    return world


def send(window, text, wait_for, *, sent_count=None):
    window.messaging.input.setText(text)
    click(window.messaging.send_button)
    if sent_count is not None:
        wait_for(lambda: len(window.messaging.conversation.messages) == sent_count, "the message")


def shown(window):
    return [(m.sent, m.text) for m in window.messaging.conversation.messages]


def test_messaging_is_closed_until_the_secure_session_is_ready(world):
    for window in (world["a"], world["b"]):
        panel = window.messaging
        assert not panel.input.isEnabled()
        assert not panel.send_button.isEnabled() and not panel.disconnect_button.isEnabled()
        assert panel.status_badge.text() == "No secure session"
        assert panel.encryption_badge.text() == "Encryption: inactive"
        assert window.tabs.tabText(1) == "Secure Messaging"


def test_messages_are_sent_and_received_in_both_directions(session, wait_for):
    a, b = session["a"], session["b"]
    assert a.messaging.status_badge.text() == "Secure session ready"
    assert a.messaging.peer_label.text() == "Peer: client-b"
    assert stage_status(a, Stage.SECURE_MESSAGING) == "Completed"
    assert "accepted the Session Key" in a.stages.detail_of(Stage.SECURE_MESSAGING)
    assert "Client B accepted the Session Key" in a.peer_notice.text()

    send(a, TURKISH, wait_for, sent_count=1)
    wait_for(lambda: shown(b) == [(False, TURKISH)], "the message at Client B")
    send(b, SECRET, wait_for, sent_count=2)
    wait_for(lambda: shown(a) == [(True, TURKISH), (False, SECRET)], "the reply at Client A")

    assert a.messaging.input.text() == ""  # the input is cleared after a successful send
    assert a.messaging.encryption_badge.text().startswith("AES-256-GCM")
    assert a.messaging.counter_label.text() == "Sent: 1   Received and verified: 1"
    # a sent message says "Sent", never "Delivered": the protocol has no delivery receipt
    for window in (a, b):
        text = all_texts(window)
        assert "Delivered" not in text and "Sent, encrypted (delivery is not confirmed)" in text
    log_a, log_b = a.log.toPlainText(), b.log.toPlainText()
    for line in ("Secure session ready", "Message encrypted", "Encrypted message sent"):
        assert line in log_a
    for line in ("Secure session ready", "Authentication tag verified", "Message decrypted"):
        assert line in log_b
    # the logs never show message text or keys
    for log in (log_a, log_b):
        assert TURKISH not in log and SECRET not in log
    keys = a._client._keys
    known = {*session["fingerprints"], ca_fingerprint(session["ca"])}
    for window in (a, b):
        text = all_texts(window)
        assert keys.master_key.master_key.hex() not in text
        assert keys.session_key.session_key.hex() not in text
        assert hex_values(text) <= known


@pytest.mark.parametrize(
    "text, message",
    [("", "empty"), ("   ", "empty"), ("x" * (MAX_MESSAGE_BYTES + 1), "at most 4096 bytes")],
)
def test_empty_and_oversize_messages_are_not_sent(session, wait_for, text, message):
    a, b = session["a"], session["b"]

    a.messaging.input.setText(text)
    click(a.messaging.send_button)

    assert message in a.messaging.notice.text()
    assert a.messaging.conversation.messages == [] and b.messaging.conversation.messages == []
    assert a.messaging.send_button.isEnabled()  # the session goes on


def test_disconnecting_ends_the_session_on_both_sides_and_a_new_one_can_start(session, wait_for):
    a, b = session["a"], session["b"]
    first_keys = (a._client.master_key, a._client.session_key)
    send(a, SECRET, wait_for, sent_count=1)

    click(a.messaging.disconnect_button)
    wait_for(lambda: not b.messaging.send_button.isEnabled(), "Client B to notice")

    for window in (a, b):
        assert window.messaging.status_badge.text() == "Session disconnected"
        assert not window.messaging.input.isEnabled()
        assert "Session disconnected" in window.log.toPlainText()
        assert window.stages.detail_of(Stage.SECURE_MESSAGING).startswith("Session ended")
    assert (a._client.master_key, a._client.session_key) == (None, None)
    assert a.establish_button.isEnabled() and b.stop_listen_button.isEnabled()

    establish(a, b.peer_port_spin.value(), wait_for)  # everything runs again
    wait_for(lambda: b.messaging.send_button.isEnabled(), "the new session")
    assert a.messaging.conversation.messages == []  # a new conversation; nothing was saved
    send(b, "second session", wait_for, sent_count=1)
    wait_for(lambda: shown(a) == [(False, "second session")], "the message at Client A")
    assert (a._client.master_key, a._client.session_key) != first_keys


def test_an_invalid_message_on_the_wire_ends_the_session_and_shows_nothing(session, wait_for):
    a, b = session["a"], session["b"]
    forged = {"sequence": 99, "ciphertext": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}

    a._channel._connection.send_message("SECURE_MESSAGE", forged)
    wait_for(lambda: not b.messaging.send_button.isEnabled(), "Client B to reject it")

    assert "Message rejected" in b.log.toPlainText()
    assert b.messaging.conversation.messages == []
    assert b.messaging.status_badge.text() == "Session disconnected"
    assert stage_status(b, Stage.SECURE_MESSAGING) == "Failed"
    assert "Messages cannot be sent" in b.messaging.notice.text()

    # one bad message ends only that session: the listener goes on and serves a new one
    assert b.listener_badge.text() == "Listening"
    wait_for(lambda: not a.messaging.send_button.isEnabled(), "Client A to notice")
    establish(a, b.peer_port_spin.value(), wait_for)
    wait_for(lambda: b.messaging.send_button.isEnabled(), "the new session")
    send(a, SECRET, wait_for, sent_count=1)
    wait_for(lambda: shown(b) == [(False, SECRET)], "the message in the new session")


def test_closing_a_window_ends_the_session_and_releases_everything(session, wait_for):
    a, b = session["a"], session["b"]

    a.close()
    wait_for(lambda: not b.messaging.send_button.isEnabled(), "Client B to notice")

    assert not a._tasks.busy and not a._sessions.busy
    assert b.listener_badge.text() == "Listening"  # Client B goes on listening
    b.close()
    assert not b._tasks.busy and not b._sessions.busy


def test_a_second_session_is_refused_while_one_is_active_and_the_first_goes_on(session, wait_for):
    a, b = session["a"], session["b"]
    first_channel = b._channel
    second_events = []

    second = a._client.open_secure_session()  # a second connection of the same Client A
    reader = threading.Thread(target=lambda: second.run(second_events.append))
    reader.start()
    wait_for(lambda: not reader.is_alive(), "the second session to end")  # the GUI thread runs

    assert [event.kind for event in second_events] == ["closed"]  # B closed the second session
    assert "second secure session was refused" in b.log.toPlainText()
    assert b._channel is first_channel and first_channel.ready
    send(b, "first session still works", wait_for, sent_count=1)
    wait_for(lambda: shown(a) == [(False, "first session still works")], "the first session")


def test_the_complete_flow_from_key_generation_to_resource_cleanup(world, wait_for, free_port):
    """Key generation, enrollment, CA trust and certificates come from the `world` setup. Then:
    certificate exchange, Master Key, Session Key, messages both ways, disconnect and closing."""
    ca, a, b = world["ca"], world["a"], world["b"]
    assert ca.issued_card.value_label.text() == "2"  # both certificates were issued by the CA
    port = free_port()
    start_listening(b, port, wait_for)
    establish(a, port, wait_for)
    wait_for(lambda: b.messaging.send_button.isEnabled(), "the secure session")
    assert [stage_status(window, stage) for window in (a, b) for stage in Stage] == [
        "Completed"
    ] * (2 * len(Stage))

    send(a, TURKISH, wait_for, sent_count=1)
    wait_for(lambda: shown(b) == [(False, TURKISH)], "the message at Client B")
    send(b, SECRET, wait_for, sent_count=2)
    wait_for(lambda: shown(a) == [(True, TURKISH), (False, SECRET)], "the reply at Client A")
    click(a.messaging.disconnect_button)
    wait_for(lambda: not b.messaging.send_button.isEnabled(), "the disconnect")
    assert (a._client.master_key, a._client.session_key) == (None, None)

    for window in (a, b, ca):
        window.close()
    for closed_port in (port, world["ca_port"]):
        with pytest.raises(NetworkError):
            Connection.connect(LOOPBACK_HOST, closed_port, timeout=1.0)
    for window in (a, b, ca):
        assert not window._tasks.busy
    assert not a._sessions.busy and not b._sessions.busy
