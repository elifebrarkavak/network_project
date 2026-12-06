"""Encrypted messaging over real loopback TCP: CA, Client A and Client B, one connection."""

import queue
import threading

import pytest
from client_lab import WAIT_SECONDS, Lab, Relay

from core.networking.exceptions import NetworkError
from core.protocols.secure_messaging import Ended, Incoming
from core.protocols.session_key_exchange import SESSION_KEY_CONFIRMATION, SESSION_KEY_REQUEST

TURKISH = "Merhaba dünya! Şişli'de çay içelim mi? ığüşöç İĞÜŞÖÇ 👍"
SECRET = "the secret meeting is at noon"  # noqa: S105  (a test message, not a password)


class Listener:
    """What Client B's application does: it collects the channels and the events of each one."""

    def __init__(self):
        self.channels = queue.Queue()
        self.events = {}

    def __call__(self, result):
        if isinstance(result, Exception):
            self.channels.put(result)
            return None
        events = self.events[result] = queue.Queue()
        self.channels.put(result)
        return events.put

    def next_channel(self):
        channel = self.channels.get(timeout=WAIT_SECONDS)
        assert not isinstance(channel, Exception), channel
        return channel

    def next_event(self, channel):
        return self.events[channel].get(timeout=WAIT_SECONDS)


@pytest.fixture
def lab(tmp_path, start_ca):
    lab = Lab(tmp_path, start_ca)
    lab.obtain_certificates()
    yield lab
    for responder in lab.responders:
        responder.shutdown()


@pytest.fixture
def listener(lab):
    listener = Listener()
    lab.start_responder(secure_session=listener)
    return listener


def run_reader(channel):
    """A reader thread for Client A, like the window has one. Returns (events, thread)."""
    events = queue.Queue()
    thread = threading.Thread(target=lambda: channel.run(events.put))
    thread.start()
    return events, thread


def test_the_protocols_and_the_messages_use_one_connection_and_the_network_shows_no_text(
    lab, listener
):
    relay = Relay(lab.a.settings.responder_host, lab.a.settings.responder_port)
    lab.configure(lab.a, responder_port=relay.port)
    try:
        channel_a = lab.a.open_secure_session()
        channel_b = listener.next_channel()
        events_a, reader = run_reader(channel_a)

        channel_a.send_text(SECRET)
        channel_a.send_text(TURKISH)
        assert listener.next_event(channel_b) == Incoming(0, SECRET)
        assert listener.next_event(channel_b) == Incoming(1, TURKISH)
        channel_b.send_text("Merhaba A")
        assert events_a.get(timeout=WAIT_SECONDS) == Incoming(1, "Merhaba A")
        channel_a.close()
        assert listener.next_event(channel_b).kind == "closed"
        reader.join(WAIT_SECONDS)
    finally:
        relay.close()

    assert relay.connections == 1
    assert relay.message_types("to_listener") == [
        "CERTIFICATE_EXCHANGE",
        "MASTER_KEY_1",
        "MASTER_KEY_3",
        "MASTER_KEY_4",
        SESSION_KEY_REQUEST,
        SESSION_KEY_CONFIRMATION,
        "SECURE_MESSAGE",
        "SECURE_MESSAGE",
        "SECURE_SESSION_CLOSE",
    ]
    assert relay.message_types("to_client") == [
        "CERTIFICATE_EXCHANGE",
        "MASTER_KEY_2",
        "SESSION_KEY_RESPONSE",
        "SECURE_SESSION_READY",
        "SECURE_MESSAGE",
    ]
    captured = bytes(relay.captured["to_listener"] + relay.captured["to_client"])
    for text in (SECRET, TURKISH, "Merhaba A", "noon"):
        assert text.encode() not in captured


def test_the_session_ends_with_the_connection_and_a_new_one_starts_everything_again(lab, listener):
    first_a = lab.a.open_secure_session()
    first_b = listener.next_channel()
    keys_of_first = (lab.a.master_key, lab.a.session_key)
    assert None not in keys_of_first

    first_a.close()

    assert listener.next_event(first_b) == Ended("the peer closed the session", "closed")
    for channel in (first_a, first_b):
        assert channel._send_key == b"" and channel._receive_key == b""  # the keys are dropped
        assert channel.state.value == "CLOSED"
    assert (lab.a.master_key, lab.a.session_key) == (None, None)
    with pytest.raises(NetworkError):
        first_a._connection.send_message("SECURE_MESSAGE", {})

    second_a = lab.a.open_secure_session()  # all protocols run again, on a new connection
    second_b = listener.next_channel()
    second_a.send_text("again")

    assert listener.next_event(second_b) == Incoming(0, "again")
    assert (lab.a.master_key, lab.a.session_key) != keys_of_first
    assert second_a._send_key != first_a._send_key
    second_a.close()


def test_stopping_the_responder_ends_the_session_of_client_a(lab, listener):
    channel_a = lab.a.open_secure_session()
    listener.next_channel()
    events_a, reader = run_reader(channel_a)

    lab.responders[0].shutdown()

    event = events_a.get(timeout=WAIT_SECONDS)
    reader.join(WAIT_SECONDS)
    assert isinstance(event, Ended) and event.kind in ("lost", "closed")
    assert channel_a.state.value in ("FAILED", "CLOSED")
    assert lab.a.session_key is None
    with pytest.raises(Exception, match="not ready|ended"):
        channel_a.send_text("after")


def test_two_sessions_at_the_same_time_keep_their_messages_apart(lab, listener):
    first_a = lab.a.open_secure_session()
    first_b = listener.next_channel()
    second_a = lab.a.open_secure_session()
    second_b = listener.next_channel()

    first_a.send_text("for the first")
    second_a.send_text("for the second")

    assert listener.next_event(first_b) == Incoming(0, "for the first")
    assert listener.next_event(second_b) == Incoming(0, "for the second")
    assert listener.events[first_b].empty() and listener.events[second_b].empty()
    assert first_a._send_key != second_a._send_key
    for channel in (first_a, second_a):
        channel.close()


def test_the_default_behaviour_without_messaging_still_closes_the_connection(lab):
    results = queue.Queue()
    lab.start_responder(session_results=results.put)  # no secure session requested

    keys = lab.a.establish_with_peer()

    assert results.get(timeout=WAIT_SECONDS).session_key is not None
    assert keys.session_key.session_key is not None
