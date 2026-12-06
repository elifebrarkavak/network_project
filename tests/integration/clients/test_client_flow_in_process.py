import queue
import socket
import threading

import pytest

from apps.client_common import runner
from apps.client_common.runner import EXIT_ERROR, EXIT_OK, run_client
from apps.client_common.service import Client
from apps.client_common.settings import ROLE_A, ROLE_B
from core.certificates.serialization import certificate_to_pem
from core.crypto.hashing import public_key_fingerprint
from core.networking.connection import Connection
from core.networking.constants import LOOPBACK_HOST
from core.protocols.certificate_exchange import CERTIFICATE_EXCHANGE
from core.protocols.master_key_exchange import HandshakeState
from core.protocols.session_key_exchange import SessionKeyState

WAIT_SECONDS = 5.0


def free_port():
    with socket.socket() as probe:
        probe.bind((LOOPBACK_HOST, 0))
        return probe.getsockname()[1]


class World:
    """A settings file, a running CA and fixed client keys, so both clients run inside the test."""

    def __init__(self, tmp_path, start_ca, monkeypatch, client_a_key, client_b_key):
        keys = iter([client_b_key, client_a_key])  # Client B creates its key first in these tests
        monkeypatch.setattr(
            "apps.client_common.service.generate_rsa_private_key", lambda: next(keys)
        )
        self.fingerprint_a = public_key_fingerprint(client_a_key.public_key())
        self.fingerprint_b = public_key_fingerprint(client_b_key.public_key())
        server, authority = start_ca()
        pem = tmp_path / "ca.pem"
        pem.write_bytes(certificate_to_pem(authority.certificate))
        self.responder_port = free_port()
        config = tmp_path / "settings.toml"
        lines = [
            "[certificate_authority]",
            f"port = {server.address[1]}",
            f"timeout_seconds = {WAIT_SECONDS}",
            "[client_b]",
            f"port = {self.responder_port}",
            "[trust]",
            f'ca_certificate = "{pem.as_posix()}"',
            f'ca_fingerprint = "{authority.fingerprint}"',
        ]
        config.write_text("\n".join(lines), encoding="utf-8")
        self.arguments = ["--config", str(config)]
        self.reports = queue.Queue()
        self.key_reports = queue.Queue()
        self.session_reports = queue.Queue()
        self.listening = threading.Event()

        original_report = runner._report_exchange
        original_key_report = runner._report_master_key
        original_session_report = runner._report_session_key
        original_start = Client.start_responder

        def report(result):
            original_report(result)
            self.reports.put(result)

        def start_and_signal(client, *arguments):
            responder = original_start(client, *arguments)
            self.listening.set()
            return responder

        def report_key(result):
            original_key_report(result)
            self.key_reports.put(result)

        monkeypatch.setattr(runner, "_report_exchange", report)

        def report_session(result):
            original_session_report(result)
            self.session_reports.put(result)

        monkeypatch.setattr(runner, "_report_master_key", report_key)
        monkeypatch.setattr(runner, "_report_session_key", report_session)
        monkeypatch.setattr(Client, "start_responder", start_and_signal)


@pytest.fixture
def world(tmp_path, start_ca, monkeypatch, client_a_key, client_b_key):
    return World(tmp_path, start_ca, monkeypatch, client_a_key, client_b_key)


def test_both_clients_run_the_whole_flow_and_survive_a_bad_message(world, capsys):
    stop_b, b_has_its_key, results = threading.Event(), threading.Event(), []

    def ask_b(prompt):
        b_has_its_key.set()
        return ""

    thread_b = threading.Thread(
        target=lambda: results.append(
            run_client(ROLE_B, world.arguments, ask=ask_b, stop_event=stop_b)
        )
    )
    thread_b.start()
    assert b_has_its_key.wait(WAIT_SECONDS)
    confirmations = []

    def ask_a(prompt):
        confirmations.append(prompt)
        if len(confirmations) == 2:
            assert world.listening.wait(WAIT_SECONDS)
            with Connection.connect(LOOPBACK_HOST, world.responder_port, WAIT_SECONDS) as bad:
                bad.send_message(CERTIFICATE_EXCHANGE, {})
                assert isinstance(world.reports.get(timeout=WAIT_SECONDS), Exception)
        return ""

    code_a = run_client(ROLE_A, world.arguments, ask=ask_a)
    peer_of_b = world.reports.get(timeout=WAIT_SECONDS)
    key_of_b = world.key_reports.get(timeout=WAIT_SECONDS)
    keys_of_b = world.session_reports.get(timeout=WAIT_SECONDS)
    stop_b.set()
    thread_b.join(WAIT_SECONDS)

    captured = capsys.readouterr()
    assert code_a == EXIT_OK
    assert results == [EXIT_OK]
    assert public_key_fingerprint(peer_of_b.public_key()) == world.fingerprint_a
    assert (
        f"public key fingerprint: {world.fingerprint_b}"
        in captured.out.split("Certificate exchange")[-1]
    )
    assert captured.out.count("Certificate received and verified") == 2
    assert "Waiting for client-a" in captured.out
    assert "A certificate exchange failed" in captured.err
    assert "Failed:" not in captured.err
    assert "Protocol failed" not in captured.err
    assert key_of_b.state is HandshakeState.KEY_ACCEPTED
    assert keys_of_b.session_key.state is SessionKeyState.KEY_ACCEPTED
    for line in ("Session key received", "Session key confirmation sent", "Session key accepted"):
        assert captured.out.count(line) == 1
    assert "Master key possession verified" in captured.out
    assert "Master key sent" in captured.out
    assert captured.out.count("Nonce challenge verified") == 2
    assert captured.out.count("Master key exchange started") == 2
    assert captured.out.count("Master key accepted") == 1
    shown = captured.out + captured.err
    assert key_of_b.master_key.hex() not in shown
    assert keys_of_b.session_key.session_key.hex() not in shown


def test_client_b_stops_when_it_cannot_listen(world, capsys):
    with socket.socket() as occupied:
        occupied.bind((LOOPBACK_HOST, world.responder_port))
        occupied.listen()

        code = run_client(ROLE_B, world.arguments, ask=lambda prompt: "")

    assert code == EXIT_ERROR
    assert "Cannot continue" in capsys.readouterr().err
