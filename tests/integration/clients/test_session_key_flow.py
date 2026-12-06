"""The Session Key protocol over real loopback TCP: CA, Client A and Client B.

The three protocols run on one connection: certificate exchange (2 messages), Master Key (4) and
Session Key (3). Raw initiators and a fake responder play recording or misbehaving clients, so
that both sides can be tested at the wire level.
"""

import base64
import queue
import threading

import pytest
from client_lab import (
    WAIT_SECONDS,
    Lab,
    assert_closed_by_the_other_side,
    dial,
    exchange_certificates,
    next_result,
    run_master_key_exchange,
    tampered,
    types,
)

from core.crypto.aes import aes_gcm_encrypt
from core.crypto.randomness import generate_symmetric_key
from core.networking.exceptions import ConnectionClosedError, NetworkError, NetworkTimeoutError
from core.protocols.certificate_exchange import CERTIFICATE_EXCHANGE, respond_to_exchange
from core.protocols.exceptions import MasterKeyExchangeError, SessionKeyExchangeError
from core.protocols.master_key_exchange import (
    MASTER_KEY_MESSAGE_1,
    MASTER_KEY_MESSAGE_2,
    MASTER_KEY_MESSAGE_3,
    MASTER_KEY_MESSAGE_4,
    HandshakeState,
    MasterKeyResult,
    respond_to_master_key_exchange,
)
from core.protocols.session_key_exchange import (
    SESSION_KEY_CONFIRMATION,
    SESSION_KEY_REQUEST,
    SESSION_KEY_RESPONSE,
    EstablishedKeys,
    SessionKeyInitiator,
    SessionKeyResponder,
    SessionKeyState,
    initiate_session_key_exchange,
)

SHORT_TIMEOUT_SECONDS = 0.3
MASTER_KEY_PROGRESS = [
    "Master key exchange started",
    "Nonce challenge verified",
    "Master key sent",
]


@pytest.fixture
def lab(tmp_path, start_ca):
    lab = Lab(tmp_path, start_ca)
    lab.obtain_certificates()
    yield lab
    for responder in lab.responders:
        responder.shutdown()


def start_responder(lab, **options):
    """Start Client B. Returns the queues of what B reports for each of the three protocols."""
    exchanges, masters, sessions = queue.Queue(), queue.Queue(), queue.Queue()
    lab.start_responder(exchanges.put, masters.put, session_results=sessions.put, **options)
    return exchanges, masters, sessions


def raw_master_key(lab, connection):
    return run_master_key_exchange(lab, connection, exchange_certificates(lab, connection))


def raw_session(lab, connection):
    """Client A on a raw connection after the Master Key protocol: (session handshake, result)."""
    master_key = raw_master_key(lab, connection)
    return SessionKeyInitiator(master_key, "client-a", "client-b"), master_key


def full_session(lab, connection):
    master_key = raw_master_key(lab, connection)
    return master_key, initiate_session_key_exchange(connection, master_key, "client-a", "client-b")


# --- the whole flow -----------------------------------------------------------------------------


def test_the_three_protocols_run_on_one_connection_in_nine_peer_messages(lab):
    _, _, sessions = start_responder(lab)

    with dial(lab) as connection:
        master_key, session_key = full_session(lab, connection)

        assert types(connection.sent) == [
            CERTIFICATE_EXCHANGE,
            MASTER_KEY_MESSAGE_1,
            MASTER_KEY_MESSAGE_3,
            MASTER_KEY_MESSAGE_4,
            SESSION_KEY_REQUEST,
            SESSION_KEY_CONFIRMATION,
        ]
        assert types(connection.received) == [
            CERTIFICATE_EXCHANGE,
            MASTER_KEY_MESSAGE_2,
            SESSION_KEY_RESPONSE,
        ]
        assert len(connection.sent) + len(connection.received) == 2 + 4 + 3
        assert not connection.closed  # left open for what follows in later stages
        keys_of_b = next_result(sessions)

    assert keys_of_b.master_key.master_key == master_key.master_key
    assert keys_of_b.session_key.session_key == session_key.session_key


def test_both_clients_get_the_same_master_key_and_session_key(lab):
    progress_a, progress_b = [], []
    exchanges, masters, sessions = start_responder(lab, progress=progress_b.append)

    keys_a = lab.a.establish_with_peer(progress=progress_a.append)
    keys_b = next_result(sessions)

    assert isinstance(keys_a, EstablishedKeys) and isinstance(keys_b, EstablishedKeys)
    assert keys_a.master_key.state is HandshakeState.KEY_SENT
    assert keys_a.session_key.state is SessionKeyState.CONFIRMATION_SENT  # not proven accepted
    assert keys_b.master_key.state is HandshakeState.KEY_ACCEPTED
    assert keys_b.session_key.state is SessionKeyState.KEY_ACCEPTED
    assert keys_a.master_key.master_key == keys_b.master_key.master_key
    assert keys_a.session_key.session_key == keys_b.session_key.session_key
    assert len(keys_a.session_key.session_key) == 32
    assert keys_a.session_key.session_key != keys_a.master_key.master_key
    assert (lab.a.master_key, lab.a.session_key) == (
        keys_a.master_key.master_key,
        keys_a.session_key.session_key,
    )
    assert (lab.b.master_key, lab.b.session_key) == (lab.a.master_key, lab.a.session_key)
    assert progress_a == [
        *MASTER_KEY_PROGRESS,
        "Session key exchange started",
        "Master key possession verified",
        "Session key received",
        "Session key confirmation sent",
    ]
    assert progress_b == [
        *MASTER_KEY_PROGRESS[:2],
        "Master key signature verified",
        "Master key accepted",
        "Session key exchange started",
        "Session key sent",
        "Session key confirmation verified",
        "Session key accepted",
    ]
    assert next_result(masters).state is HandshakeState.KEY_ACCEPTED
    assert exchanges.qsize() == 1


def test_a_new_handshake_gives_new_keys(lab):
    _, _, sessions = start_responder(lab)

    first = lab.a.establish_with_peer()
    first_of_b = next_result(sessions)
    second = lab.a.establish_with_peer()
    second_of_b = next_result(sessions)

    assert first.session_key.session_key == first_of_b.session_key.session_key
    assert second.session_key.session_key == second_of_b.session_key.session_key
    assert first.session_key.session_key != second.session_key.session_key
    assert first.master_key.master_key != second.master_key.master_key


def test_concurrent_connections_keep_their_keys_apart(lab):
    _, _, sessions = start_responder(lab)
    barrier, finished = threading.Barrier(2), queue.Queue()
    results, errors = {}, []

    def run(index):
        try:
            with dial(lab) as connection:
                master_key = raw_master_key(lab, connection)
                barrier.wait(WAIT_SECONDS)  # both Session Key handshakes run at the same time
                session_key = initiate_session_key_exchange(
                    connection, master_key, "client-a", "client-b"
                )
                results[index] = (master_key.master_key, session_key.session_key)
                next_result(finished)  # keep the connection open until both have finished
        except Exception as error:
            errors.append(error)

    threads = [threading.Thread(target=run, args=(index,)) for index in (0, 1)]
    for thread in threads:
        thread.start()
    keys_of_b = [next_result(sessions), next_result(sessions)]
    finished.put(None)
    finished.put(None)
    for thread in threads:
        thread.join(WAIT_SECONDS)

    assert errors == []
    pairs_of_a = set(results.values())
    pairs_of_b = {(keys.master_key.master_key, keys.session_key.session_key) for keys in keys_of_b}
    assert len(pairs_of_a) == 2
    assert pairs_of_a == pairs_of_b  # each Ks arrives together with its own Km
    assert len({key for pair in pairs_of_a for key in pair}) == 4
    assert (lab.b.master_key, lab.b.session_key) in pairs_of_b  # the shared fields do not mix


# --- what the responder does not accept ---------------------------------------------------------


def test_the_responder_does_not_start_the_session_key_protocol_without_a_master_key(lab):
    _, masters, sessions = start_responder(lab)

    with dial(lab) as connection:
        exchange_certificates(lab, connection)
        connection.send_message(SESSION_KEY_REQUEST, {"initiator_id": "client-a", "nonce": "AAAA"})
        error = next_result(masters)
        assert_closed_by_the_other_side(connection)

    assert isinstance(error, MasterKeyExchangeError)
    assert sessions.empty()
    assert lab.b.session_key is None


def request_for(session):
    return SESSION_KEY_REQUEST, session.create_message_1()


def confirmation_first(lab, connection, session):
    connection.send_message(SESSION_KEY_CONFIRMATION, {"ciphertext": "AAAA"})


def master_key_message_instead(lab, connection, session):
    connection.send_message(MASTER_KEY_MESSAGE_1, {"ciphertext": "AAAA"})


def unknown_type(lab, connection, session):
    connection.send_message("PING", {})


def empty_request(lab, connection, session):
    connection.send_message(SESSION_KEY_REQUEST, {})


def request_of_another_client(lab, connection, session):
    message = session.create_message_1()
    connection.send_message(SESSION_KEY_REQUEST, {**message, "initiator_id": "client-x"})


def request_with_a_short_nonce(lab, connection, session):
    message = session.create_message_1()
    short = base64.b64encode(base64.b64decode(message["nonce"])[:31]).decode()
    connection.send_message(SESSION_KEY_REQUEST, {**message, "nonce": short})


def request_with_a_bad_nonce(lab, connection, session):
    connection.send_message(
        SESSION_KEY_REQUEST, {**session.create_message_1(), "nonce": "not base64!"}
    )


def repeated_request(lab, connection, session):
    message = session.create_message_1()
    connection.send_message(SESSION_KEY_REQUEST, message)
    connection.receive_message()
    connection.send_message(SESSION_KEY_REQUEST, message)


def garbage_confirmation(lab, connection, session):
    connection.send_message(SESSION_KEY_REQUEST, session.create_message_1())
    connection.receive_message()
    connection.send_message(SESSION_KEY_CONFIRMATION, {"ciphertext": "AAAA"})


def confirmation_with_a_wrong_key(lab, connection, session):
    connection.send_message(SESSION_KEY_REQUEST, session.create_message_1())
    connection.receive_message()
    wrong = aes_gcm_encrypt(generate_symmetric_key(), bytes(32))
    connection.send_message(
        SESSION_KEY_CONFIRMATION, {"ciphertext": base64.b64encode(wrong).decode()}
    )


def tampered_confirmation(lab, connection, session):
    connection.send_message(SESSION_KEY_REQUEST, session.create_message_1())
    session.handle_message_2(connection.receive_message().payload)
    connection.send_message(SESSION_KEY_CONFIRMATION, tampered(session.create_message_3()))


BAD_BEHAVIOURS = [
    confirmation_first,
    master_key_message_instead,
    unknown_type,
    empty_request,
    request_of_another_client,
    request_with_a_short_nonce,
    request_with_a_bad_nonce,
    repeated_request,
    garbage_confirmation,
    confirmation_with_a_wrong_key,
    tampered_confirmation,
]


@pytest.mark.parametrize("behaviour", BAD_BEHAVIOURS, ids=lambda function: function.__name__)
def test_the_responder_rejects_a_bad_message_closes_and_keeps_no_keys(lab, behaviour):
    _, _, sessions = start_responder(lab)

    with dial(lab) as connection:
        session, _ = raw_session(lab, connection)
        behaviour(lab, connection, session)
        error = next_result(sessions)
        assert_closed_by_the_other_side(connection)

    assert isinstance(error, SessionKeyExchangeError)
    assert (lab.b.master_key, lab.b.session_key) == (None, None)


def test_message_3_of_an_earlier_session_is_rejected(lab):
    _, _, sessions = start_responder(lab)
    with dial(lab) as first_connection:
        full_session(lab, first_connection)
        recorded_confirmation = first_connection.sent[-1][1]
        next_result(sessions)

    with dial(lab) as second_connection:
        session, _ = raw_session(lab, second_connection)
        second_connection.send_message(SESSION_KEY_REQUEST, session.create_message_1())
        second_connection.receive_message()
        second_connection.send_message(SESSION_KEY_CONFIRMATION, recorded_confirmation)
        error = next_result(sessions)
        assert_closed_by_the_other_side(second_connection)

    assert isinstance(error, SessionKeyExchangeError)
    assert (lab.b.master_key, lab.b.session_key) == (None, None)


def test_a_missing_message_ends_with_a_timeout(lab):
    lab.configure(lab.b, timeout_seconds=SHORT_TIMEOUT_SECONDS)
    _, _, sessions = start_responder(lab)

    with dial(lab) as connection:
        raw_session(lab, connection)  # the Master Key protocol, then silence
        error = next_result(sessions)
        assert_closed_by_the_other_side(connection)

    assert isinstance(error, NetworkTimeoutError)
    assert (lab.b.master_key, lab.b.session_key) == (None, None)


def test_a_connection_lost_in_the_middle_ends_the_handshake(lab):
    _, _, sessions = start_responder(lab)

    with dial(lab) as connection:
        session, _ = raw_session(lab, connection)
        connection.send_message(SESSION_KEY_REQUEST, session.create_message_1())
        assert connection.receive_message().type == SESSION_KEY_RESPONSE
    error = next_result(sessions)

    assert isinstance(error, ConnectionClosedError)
    assert (lab.b.master_key, lab.b.session_key) == (None, None)


def test_a_failed_new_session_neither_keeps_nor_uses_the_old_keys(lab):
    _, _, sessions = start_responder(lab)
    first = lab.a.establish_with_peer()
    assert next_result(sessions).session_key.session_key == first.session_key.session_key
    assert lab.b.session_key == first.session_key.session_key

    with dial(lab) as connection:  # a new session that fails on the responder
        session, _ = raw_session(lab, connection)
        tampered_confirmation(lab, connection, session)
        assert isinstance(next_result(sessions), SessionKeyExchangeError)
    assert (lab.b.master_key, lab.b.session_key) == (None, None)

    lab.responders[0].shutdown()  # and one that fails on the initiator
    with pytest.raises(NetworkError):
        lab.a.establish_with_peer()
    assert (lab.a.master_key, lab.a.session_key) == (None, None)


# --- what the initiator does not accept ---------------------------------------------------------


def serve_until_master_key(lab, start_server, after_master_key):
    """A fake Client B: the real certificate exchange and Master Key protocol, then a script."""

    def handle(connection):
        respond_to_exchange(connection, lab.b.certificate, lab.b.ca_certificate, "client-a")
        master_key = respond_to_master_key_exchange(
            connection,
            lab.b._private_key,
            lab.b.certificate,
            lab.a.certificate,
            lab.b.ca_certificate,
            "client-b",
            "client-a",
        )
        after_master_key(connection, master_key)

    server = start_server(handle)
    lab.configure(lab.a, responder_port=server.address[1])


def run_a_against(lab, start_server, script):
    """Run Client A against a fake B. Returns what the fake B saw when A closed the connection."""
    closed = queue.Queue()

    def after_master_key(connection, master_key):
        script(connection, master_key)
        try:
            connection.receive_message()
        except NetworkError as error:
            closed.put(error)

    serve_until_master_key(lab, start_server, after_master_key)
    return closed


def test_the_initiator_closes_the_connection_when_message_2_is_garbage(lab, start_server):
    def script(connection, master_key):
        connection.receive_message()
        connection.send_message(SESSION_KEY_RESPONSE, {"ciphertext": "AAAA"})

    closed = run_a_against(lab, start_server, script)

    with pytest.raises(SessionKeyExchangeError):
        lab.a.establish_with_peer()

    assert isinstance(next_result(closed), ConnectionClosedError)
    assert (lab.a.master_key, lab.a.session_key) == (None, None)


def test_the_initiator_rejects_an_answer_that_was_made_with_another_master_key(lab, start_server):
    def script(connection, master_key):
        wrong = MasterKeyResult(
            generate_symmetric_key(), HandshakeState.KEY_ACCEPTED, master_key.handshake_context
        )
        responder = SessionKeyResponder(wrong, "client-b", "client-a")
        message = connection.receive_message()
        connection.send_message(SESSION_KEY_RESPONSE, responder.handle_message_1(message.payload))

    closed = run_a_against(lab, start_server, script)

    with pytest.raises(SessionKeyExchangeError):
        lab.a.establish_with_peer()

    assert isinstance(next_result(closed), ConnectionClosedError)
    assert (lab.a.master_key, lab.a.session_key) == (None, None)


def test_the_initiator_rejects_a_message_of_the_wrong_type(lab, start_server):
    def script(connection, master_key):
        connection.receive_message()
        connection.send_message(SESSION_KEY_CONFIRMATION, {"ciphertext": "AAAA"})

    closed = run_a_against(lab, start_server, script)

    with pytest.raises(SessionKeyExchangeError, match="unexpected message"):
        lab.a.establish_with_peer()
    assert isinstance(next_result(closed), ConnectionClosedError)


def test_the_initiator_never_starts_the_session_key_protocol_without_a_master_key(
    lab, start_server
):
    seen = queue.Queue()

    def handle(connection):
        respond_to_exchange(connection, lab.b.certificate, lab.b.ca_certificate, "client-a")
        connection.receive_message()  # message 1 of the Master Key protocol
        connection.send_message(MASTER_KEY_MESSAGE_2, {"ciphertext": "AAAA"})
        try:
            seen.put(connection.receive_message().type)
        except NetworkError as error:
            seen.put(error)

    lab.configure(lab.a, responder_port=start_server(handle).address[1])

    with pytest.raises(MasterKeyExchangeError):
        lab.a.establish_with_peer()

    assert isinstance(next_result(seen), ConnectionClosedError)  # not SESSION_KEY_REQUEST
    assert (lab.a.master_key, lab.a.session_key) == (None, None)


def test_a_responder_that_never_answers_ends_with_a_timeout(lab, start_server):
    done = threading.Event()
    run_a_against(lab, start_server, lambda connection, master_key: done.wait(WAIT_SECONDS))
    lab.configure(lab.a, timeout_seconds=SHORT_TIMEOUT_SECONDS)

    with pytest.raises(NetworkTimeoutError):
        lab.a.establish_with_peer()
    done.set()

    assert (lab.a.master_key, lab.a.session_key) == (None, None)
