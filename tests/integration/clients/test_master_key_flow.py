"""The Master Key protocol over real loopback TCP: CA, Client A and Client B.

A raw initiator (the real `MasterKeyInitiator` on a `RecordingConnection`) plays a recording or a
misbehaving Client A, so that the responder can be tested at the wire level.
"""

import base64
import queue
import threading

import pytest
from client_lab import WAIT_SECONDS, Lab

from core.certificates.exceptions import CertificateVerificationError
from core.crypto.randomness import generate_nonce
from core.crypto.rsa import rsa_encrypt
from core.networking.connection import Connection
from core.networking.exceptions import ConnectionClosedError, NetworkError, NetworkTimeoutError
from core.protocols.certificate_exchange import (
    CERTIFICATE_EXCHANGE,
    initiate_exchange,
    respond_to_exchange,
)
from core.protocols.exceptions import MasterKeyExchangeError
from core.protocols.master_key_exchange import (
    MASTER_KEY_MESSAGE_1,
    MASTER_KEY_MESSAGE_2,
    MASTER_KEY_MESSAGE_3,
    MASTER_KEY_MESSAGE_4,
    HandshakeState,
    MasterKeyInitiator,
    MasterKeyResult,
    initiate_master_key_exchange,
)

SHORT_TIMEOUT_SECONDS = 0.3
GARBAGE_MESSAGE_4 = {"wrapped_key": "AAAA", "ciphertext": "AAAA"}


class RecordingConnection(Connection):
    """A connection that remembers every message it sent and received."""

    def __init__(self, sock, timeout):
        super().__init__(sock, timeout)
        self.sent = []
        self.received = []

    def send_message(self, message_type, payload=None):
        self.sent.append((message_type, payload))
        super().send_message(message_type, payload)

    def receive_message(self):
        message = super().receive_message()
        self.received.append((message.type, message.payload))
        return message


@pytest.fixture
def lab(tmp_path, start_ca):
    lab = Lab(tmp_path, start_ca)
    lab.obtain_certificates()
    yield lab
    for responder in lab.responders:
        responder.shutdown()


def dial(lab):
    settings = lab.a.settings
    return RecordingConnection.connect(
        settings.responder_host, settings.responder_port, settings.timeout_seconds
    )


def exchange_certificates(lab, connection):
    return initiate_exchange(connection, lab.a.certificate, lab.a.ca_certificate, "client-b")


def run_master_key_exchange(lab, connection, peer_certificate):
    return initiate_master_key_exchange(
        connection,
        lab.a._private_key,
        lab.a.certificate,
        peer_certificate,
        lab.a.ca_certificate,
        "client-a",
        "client-b",
    )


def raw_initiator(lab, connection):
    """Client A on a raw connection: the real certificate exchange, then a fresh handshake."""
    peer_certificate = exchange_certificates(lab, connection)
    return MasterKeyInitiator(
        lab.a._private_key,
        lab.a.certificate,
        peer_certificate,
        lab.a.ca_certificate,
        "client-a",
        "client-b",
    )


def send_through_message_3(connection, session):
    connection.send_message(MASTER_KEY_MESSAGE_1, session.create_message_1())
    message_3 = session.handle_message_2(connection.receive_message().payload)
    connection.send_message(MASTER_KEY_MESSAGE_3, message_3)


def types(messages):
    return [message_type for message_type, _ in messages]


def tampered(payload):
    data = bytearray(base64.b64decode(payload["ciphertext"]))
    data[20] ^= 1
    return {**payload, "ciphertext": base64.b64encode(bytes(data)).decode()}


def start_responder_with_queues(lab, **options):
    exchanges, keys = queue.Queue(), queue.Queue()
    lab.start_responder(exchanges.put, keys.put, **options)
    return exchanges, keys


def next_result(results):
    return results.get(timeout=WAIT_SECONDS)


def assert_closed_by_the_other_side(connection):
    with pytest.raises(NetworkError):
        connection.receive_message()
    assert connection.closed


# --- the whole flow -----------------------------------------------------------------------------


def test_both_clients_get_the_same_master_key_after_the_certificate_exchange(lab):
    progress_a, progress_b = [], []
    exchanges, keys = queue.Queue(), queue.Queue()
    lab.start_responder(exchanges.put, keys.put, progress_b.append)

    result_a = lab.a.establish_with_peer(exchanges.put, progress_a.append)
    result_b = next_result(keys)

    assert isinstance(result_a, MasterKeyResult) and isinstance(result_b, MasterKeyResult)
    assert result_a.state is HandshakeState.KEY_SENT
    assert result_b.state is HandshakeState.KEY_ACCEPTED
    assert len(result_a.master_key) == 32
    assert result_a.master_key == result_b.master_key
    assert lab.a.master_key == lab.b.master_key == result_a.master_key
    assert progress_a == [
        "Master key exchange started",
        "Nonce challenge verified",
        "Master key sent",
    ]
    assert progress_b == [
        "Master key exchange started",
        "Nonce challenge verified",
        "Master key signature verified",
        "Master key accepted",
    ]
    assert exchanges.qsize() == 2  # a verified certificate on each side


def test_the_four_messages_follow_the_certificate_exchange_on_one_connection(lab):
    _, keys = start_responder_with_queues(lab)

    with dial(lab) as connection:
        peer_certificate = exchange_certificates(lab, connection)
        result = run_master_key_exchange(lab, connection, peer_certificate)

        assert types(connection.sent) == [
            CERTIFICATE_EXCHANGE,
            MASTER_KEY_MESSAGE_1,
            MASTER_KEY_MESSAGE_3,
            MASTER_KEY_MESSAGE_4,
        ]
        assert types(connection.received) == [CERTIFICATE_EXCHANGE, MASTER_KEY_MESSAGE_2]
        assert not connection.closed  # left open for the next protocol
        assert next_result(keys).master_key == result.master_key


def test_a_new_handshake_uses_new_nonces_and_a_new_master_key(lab):
    _, keys = start_responder_with_queues(lab)

    first = lab.a.establish_with_peer()
    first_of_b = next_result(keys)
    second = lab.a.establish_with_peer()
    second_of_b = next_result(keys)

    assert (first.master_key, second.master_key) == (first_of_b.master_key, second_of_b.master_key)
    assert first.master_key != second.master_key


def test_concurrent_connections_keep_their_nonces_and_keys_apart(lab):
    _, keys = start_responder_with_queues(lab)
    barrier = threading.Barrier(2)
    results, errors = {}, []

    def run(index):
        try:
            with dial(lab) as connection:
                peer_certificate = exchange_certificates(lab, connection)
                barrier.wait(WAIT_SECONDS)  # both handshakes run at the same time
                results[index] = run_master_key_exchange(lab, connection, peer_certificate)
                next_result(done)  # keep the connection open until the other one has finished
        except Exception as error:
            errors.append(error)

    done = queue.Queue()
    threads = [threading.Thread(target=run, args=(index,)) for index in (0, 1)]
    for thread in threads:
        thread.start()
    keys_of_b = {next_result(keys).master_key, next_result(keys).master_key}
    done.put(None)
    done.put(None)
    for thread in threads:
        thread.join(WAIT_SECONDS)

    assert errors == []
    assert results[0].master_key != results[1].master_key
    assert {results[0].master_key, results[1].master_key} == keys_of_b


# --- what the responder does not accept ---------------------------------------------------------


def test_the_responder_does_not_start_the_protocol_without_the_certificate_exchange(lab):
    exchanges, keys = start_responder_with_queues(lab)

    with dial(lab) as connection:
        connection.send_message(MASTER_KEY_MESSAGE_1, {"ciphertext": "AAAA"})
        error = next_result(exchanges)
        assert_closed_by_the_other_side(connection)

    assert isinstance(error, Exception)
    assert keys.empty()
    assert lab.b.master_key is None


def message_3_first(lab, connection, session):
    connection.send_message(MASTER_KEY_MESSAGE_3, {"ciphertext": "AAAA"})


def message_4_first(lab, connection, session):
    connection.send_message(MASTER_KEY_MESSAGE_4, GARBAGE_MESSAGE_4)


def unknown_type(lab, connection, session):
    connection.send_message("PING", {})


def empty_message_1(lab, connection, session):
    connection.send_message(MASTER_KEY_MESSAGE_1, {})


def tampered_message_1(lab, connection, session):
    connection.send_message(MASTER_KEY_MESSAGE_1, tampered(session.create_message_1()))


def repeated_message_1(lab, connection, session):
    message_1 = session.create_message_1()
    connection.send_message(MASTER_KEY_MESSAGE_1, message_1)
    connection.receive_message()
    connection.send_message(MASTER_KEY_MESSAGE_1, message_1)


def message_3_skipped(lab, connection, session):
    connection.send_message(MASTER_KEY_MESSAGE_1, session.create_message_1())
    connection.receive_message()
    connection.send_message(MASTER_KEY_MESSAGE_4, GARBAGE_MESSAGE_4)


def wrong_n2(lab, connection, session):
    connection.send_message(MASTER_KEY_MESSAGE_1, session.create_message_1())
    connection.receive_message()
    wrong = rsa_encrypt(lab.b.certificate.public_key(), generate_nonce())
    connection.send_message(MASTER_KEY_MESSAGE_3, {"ciphertext": base64.b64encode(wrong).decode()})


def tampered_message_4(lab, connection, session):
    send_through_message_3(connection, session)
    connection.send_message(MASTER_KEY_MESSAGE_4, tampered(session.create_message_4()))


BAD_BEHAVIOURS = [
    message_3_first,
    message_4_first,
    unknown_type,
    empty_message_1,
    tampered_message_1,
    repeated_message_1,
    message_3_skipped,
    wrong_n2,
    tampered_message_4,
]


@pytest.mark.parametrize("behaviour", BAD_BEHAVIOURS, ids=lambda function: function.__name__)
def test_the_responder_rejects_a_bad_message_closes_and_accepts_no_key(lab, behaviour):
    _, keys = start_responder_with_queues(lab)

    with dial(lab) as connection:
        behaviour(lab, connection, raw_initiator(lab, connection))
        error = next_result(keys)
        assert_closed_by_the_other_side(connection)

    assert isinstance(error, MasterKeyExchangeError)
    assert lab.b.master_key is None


def test_message_4_of_an_earlier_session_is_rejected(lab):
    _, keys = start_responder_with_queues(lab)
    with dial(lab) as first_connection:
        session = raw_initiator(lab, first_connection)
        send_through_message_3(first_connection, session)
        first_connection.send_message(MASTER_KEY_MESSAGE_4, session.create_message_4())
        recorded_message_4 = first_connection.sent[-1][1]
        assert next_result(keys).state is HandshakeState.KEY_ACCEPTED

    with dial(lab) as second_connection:
        session = raw_initiator(lab, second_connection)
        send_through_message_3(second_connection, session)
        second_connection.send_message(MASTER_KEY_MESSAGE_4, recorded_message_4)
        error = next_result(keys)
        assert_closed_by_the_other_side(second_connection)

    assert isinstance(error, MasterKeyExchangeError)
    assert lab.b.master_key is None


def test_a_missing_message_ends_with_a_timeout(lab):
    lab.configure(lab.b, timeout_seconds=SHORT_TIMEOUT_SECONDS)
    _, keys = start_responder_with_queues(lab)

    with dial(lab) as connection:
        raw_initiator(lab, connection)  # the certificate exchange, then silence
        error = next_result(keys)
        assert_closed_by_the_other_side(connection)

    assert isinstance(error, NetworkTimeoutError)
    assert lab.b.master_key is None


def test_a_connection_lost_in_the_middle_ends_the_handshake(lab):
    _, keys = start_responder_with_queues(lab)

    with dial(lab) as connection:
        session = raw_initiator(lab, connection)
        connection.send_message(MASTER_KEY_MESSAGE_1, session.create_message_1())
        assert connection.receive_message().type == MASTER_KEY_MESSAGE_2
    error = next_result(keys)

    assert isinstance(error, ConnectionClosedError)
    assert lab.b.master_key is None


# --- what the initiator does not accept ---------------------------------------------------------


def test_the_initiator_does_not_start_the_protocol_when_the_certificate_is_rejected(lab):
    exchanges, keys = start_responder_with_queues(lab)
    lab.configure(lab.a, expected_peer_id="client-x")

    with pytest.raises(CertificateVerificationError):
        lab.a.establish_with_peer()

    assert lab.a.master_key is None
    assert lab.a.peer_certificate is None
    assert isinstance(next_result(keys), ConnectionClosedError)  # B never received message 1
    assert exchanges.qsize() == 1
    assert lab.b.master_key is None


def test_a_failed_new_session_neither_keeps_nor_uses_the_old_key(lab):
    _, keys = start_responder_with_queues(lab)
    first = lab.a.establish_with_peer()
    assert next_result(keys).master_key == first.master_key
    assert lab.b.master_key == first.master_key

    with dial(lab) as connection:  # a new session that fails on the responder
        tampered_message_4(lab, connection, raw_initiator(lab, connection))
        assert isinstance(next_result(keys), MasterKeyExchangeError)
    assert lab.b.master_key is None

    lab.responders[0].shutdown()  # and one that fails on the initiator
    with pytest.raises(NetworkError):
        lab.a.establish_with_peer()
    assert lab.a.master_key is None


def serve_certificate_only(lab, start_server, after_exchange):
    """A fake Client B: it does the real certificate exchange, then `after_exchange(connection)`."""

    def handle(connection):
        respond_to_exchange(connection, lab.b.certificate, lab.b.ca_certificate, "client-a")
        after_exchange(connection)

    server = start_server(handle)
    lab.configure(lab.a, responder_port=server.address[1])


def test_the_initiator_closes_the_connection_when_message_2_is_wrong(lab, start_server):
    closed = queue.Queue()

    def answer_with_garbage(connection):
        connection.receive_message()
        connection.send_message(MASTER_KEY_MESSAGE_2, {"ciphertext": "AAAA"})
        try:
            connection.receive_message()
        except NetworkError as error:
            closed.put(error)

    serve_certificate_only(lab, start_server, answer_with_garbage)

    with pytest.raises(MasterKeyExchangeError):
        lab.a.establish_with_peer()

    assert isinstance(next_result(closed), ConnectionClosedError)
    assert lab.a.master_key is None


def test_a_responder_that_never_answers_ends_with_a_timeout(lab, start_server):
    done = threading.Event()
    serve_certificate_only(lab, start_server, lambda connection: done.wait(WAIT_SECONDS))
    lab.configure(lab.a, timeout_seconds=SHORT_TIMEOUT_SECONDS)

    with pytest.raises(NetworkTimeoutError):
        lab.a.establish_with_peer()
    done.set()

    assert lab.a.master_key is None
