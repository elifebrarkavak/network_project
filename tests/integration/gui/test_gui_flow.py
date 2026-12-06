"""The whole user flow through three windows on one computer: CA, Client A and Client B.

Everything goes through widgets (typing and clicks). The backend is the real one: real TCP
connections over the loopback interface, real keys, real certificates and protocols.
"""

import pytest
from gui_lab import (
    NO_VALUE,
    all_texts,
    ca_fingerprint,
    click,
    enroll,
    export_ca_certificate,
    generate_keys,
    hex_values,
    request_certificate,
    stage_status,
    start_ca,
    trust_ca,
)

from apps.client_common.events import Stage
from apps.client_common.settings import ROLE_A, ROLE_B
from core.networking.connection import Connection
from core.networking.constants import LOOPBACK_HOST
from core.networking.exceptions import NetworkError
from ui.certificate_authority.main_window import CAWindow
from ui.client.main_window import ClientWindow

ALL_STAGES = list(Stage)


@pytest.fixture
def world(windows, wait_for, free_port, tmp_path, monkeypatch):
    """Three windows after setup: keys, enrollment, running CA, trust and both certificates."""
    ca = windows(CAWindow())
    a = windows(ClientWindow(ROLE_A))
    b = windows(ClientWindow(ROLE_B))
    fingerprint_a = generate_keys(a, wait_for)
    fingerprint_b = generate_keys(b, wait_for)
    enroll(ca, "client-a", fingerprint_a)
    enroll(ca, "client-b", fingerprint_b)
    ca_port = free_port()
    start_ca(ca, ca_port, wait_for)
    pem = tmp_path / "ca.pem"
    export_ca_certificate(ca, pem, monkeypatch)
    for client in (a, b):
        trust_ca(client, pem, ca_fingerprint(ca), ca_port, wait_for, monkeypatch)
        assert client.trust_badge.text() == "Verified"
        request_certificate(client, wait_for)
    return {
        "ca": ca,
        "a": a,
        "b": b,
        "fingerprints": {fingerprint_a, fingerprint_b},
        "ca_port": ca_port,
        "pem": pem,
    }


def start_listening(b, port, wait_for):
    b.peer_host_edit.setText(LOOPBACK_HOST)
    b.peer_port_spin.setValue(port)
    click(b.listen_button)
    wait_for(lambda: b.listener_badge.text() == "Listening", "Client B to listen")


def establish(a, port, wait_for, *, stage=Stage.SESSION_KEY):
    a.peer_port_spin.setValue(port)
    click(a.establish_button)
    wait_for(lambda: stage_status(a, stage) in ("Completed", "Failed"), "Client A's protocols")


def test_the_whole_flow_runs_through_the_three_windows(world, wait_for, free_port):
    ca, a, b = world["ca"], world["a"], world["b"]
    fingerprints_before = (a.fingerprint_edit.text(), b.fingerprint_edit.text())
    port = free_port()
    start_listening(b, port, wait_for)

    establish(a, port, wait_for)
    wait_for(lambda: stage_status(b, Stage.SESSION_KEY) == "Completed", "Client B's decision")

    # Every stage ends Completed on both sides, with the wording that fits what each side knows.
    for window in (a, b):
        assert [stage_status(window, stage) for stage in ALL_STAGES] == ["Completed"] * 6
    assert a.stages.detail_of(Stage.MASTER_KEY) == "Master key sent"
    assert a.stages.detail_of(Stage.SESSION_KEY) == "Session key confirmation sent"
    assert b.stages.detail_of(Stage.MASTER_KEY) == "Master key accepted"
    assert b.stages.detail_of(Stage.SESSION_KEY) == "Session key accepted"

    # The same private keys were used from key generation to the end.
    assert (a.fingerprint_edit.text(), b.fingerprint_edit.text()) == fingerprints_before

    # Certificates: own and verified peer certificate are shown separately.
    assert a.own_certificate_info.text_of("Subject ID") == "client-a"
    assert a.peer_certificate_info.text_of("Subject ID") == "client-b"
    assert b.own_certificate_info.text_of("Subject ID") == "client-b"
    assert b.peer_certificate_info.text_of("Subject ID") == "client-a"
    assert a.own_certificate_info.text_of("Public key algorithm") == "RSA-2048"
    assert "Verified" in a.peer_certificate_info.text_of("Verification status")

    # Both sides hold the same keys (compared in memory, never shown).
    keys_a, keys_b = a._client._keys, b._client._keys
    assert keys_a.master_key.master_key == keys_b.master_key.master_key
    assert keys_a.session_key.session_key == keys_b.session_key.session_key
    assert keys_a.session_key.session_key != keys_a.master_key.master_key

    # The activity logs show the real messages of the protocols.
    log_a, log_b = a.log.toPlainText(), b.log.toPlainText()
    for line in (
        "Certificate Exchange: Message 1 sent (A → B)",
        "Certificate Exchange: Message 2 received (B → A)",
        "Certificate Exchange: Peer certificate verified",
        "Master Key: Message 4 sent (A → B)",
        "Master Key: Key sent",
        "Session Key: Response authenticated",
        "Session Key: Confirmation sent",
    ):
        assert line in log_a, line
    for line in (
        "Certificate Exchange: Message 1 received (A → B)",
        "Master Key: Message 4 received (A → B)",
        "Master Key: Signature verified",
        "Master Key: Key accepted",
        "Session Key: Message 3 received (A → B)",
        "Session Key: Key accepted",
    ):
        assert line in log_b, line
    assert "Key accepted" not in log_a  # A never claims what only B can know

    # The CA window counted the two real requests.
    assert ca.issued_card.value_label.text() == "2"
    assert ca.enrolled_card.value_label.text() == "2"
    assert ca.rejected_card.value_label.text() == "0"
    assert ca.issued_table.rowCount() == 2
    assert {ca.issued_table.item(row, 0).text() for row in range(2)} == {"client-a", "client-b"}
    assert "Certificate issued to client-a" in ca.log.toPlainText()

    # No secret is displayed anywhere: only the public fingerprints appear as 256-bit values.
    shown = {*world["fingerprints"], ca_fingerprint(ca)}
    for window in (ca, a, b):
        text = all_texts(window)
        assert "PRIVATE KEY" not in text
        assert hex_values(text) <= shown
        assert keys_a.master_key.master_key.hex() not in text
        assert keys_a.session_key.session_key.hex() not in text


def test_a_failed_connection_is_shown_and_the_window_stays_usable(world, wait_for, free_port):
    a = world["a"]
    closed_port = free_port()  # nobody listens here

    establish(a, closed_port, wait_for, stage=Stage.CERTIFICATE_EXCHANGE)

    assert stage_status(a, Stage.CERTIFICATE_EXCHANGE) == "Failed"
    assert [stage_status(a, s) for s in (Stage.MASTER_KEY, Stage.SESSION_KEY)] == ["Pending"] * 2
    assert "cannot connect" in a.peer_notice.text()
    assert "Protocol failed" in a.log.toPlainText()
    assert a.establish_button.isEnabled()  # the user can try again
    assert a.own_certificate_info.text_of("Subject ID") == "client-a"  # the certificate is kept


def test_a_wrong_expected_peer_stops_the_protocols_on_both_sides(world, wait_for, free_port):
    a, b = world["a"], world["b"]
    port = free_port()
    start_listening(b, port, wait_for)
    a.peer_id_edit.setText("client-x")

    establish(a, port, wait_for, stage=Stage.CERTIFICATE_EXCHANGE)

    assert stage_status(a, Stage.CERTIFICATE_EXCHANGE) == "Failed"
    assert stage_status(a, Stage.MASTER_KEY) == "Pending"
    assert a.peer_certificate_info.text_of("Subject ID") == NO_VALUE
    assert "Protocol failed" in a.peer_notice.text()


def test_client_b_can_serve_a_second_connection_after_a_failed_one(world, wait_for, free_port):
    a, b = world["a"], world["b"]
    port = free_port()
    start_listening(b, port, wait_for)
    a.peer_id_edit.setText("client-x")
    establish(a, port, wait_for, stage=Stage.CERTIFICATE_EXCHANGE)
    wait_for(lambda: stage_status(b, Stage.MASTER_KEY) == "Failed", "Client B to notice")

    a.peer_id_edit.setText("client-b")
    establish(a, port, wait_for)
    wait_for(lambda: stage_status(b, Stage.SESSION_KEY) == "Completed", "Client B's decision")

    assert stage_status(a, Stage.SESSION_KEY) == "Completed"
    assert [stage_status(b, stage) for stage in ALL_STAGES] == ["Completed"] * 6


def test_closing_the_windows_releases_the_sockets(world, wait_for, free_port):
    ca, a, b = world["ca"], world["a"], world["b"]
    port = free_port()
    start_listening(b, port, wait_for)
    establish(a, port, wait_for)

    for window in (a, b, ca):
        window.close()

    for listening_port in (port, world["ca_port"]):
        with pytest.raises(NetworkError):
            Connection.connect(LOOPBACK_HOST, listening_port, timeout=1.0)
    assert not a._tasks.busy and not b._tasks.busy and not ca._tasks.busy


def test_a_connection_in_progress_can_be_cancelled(world, wait_for, start_server):
    import threading

    a = world["a"]
    release = threading.Event()
    server = start_server(lambda connection: release.wait(10))  # accepts, then says nothing

    a.peer_port_spin.setValue(server.address[1])
    click(a.establish_button)
    wait_for(lambda: a.cancel_button.isEnabled() and a._tasks.busy, "the connection to start")
    assert not a.establish_button.isEnabled()  # the window is busy, not frozen
    click(a.cancel_button)
    wait_for(lambda: stage_status(a, Stage.CERTIFICATE_EXCHANGE) == "Failed", "the cancellation")
    release.set()

    assert "Cancelled by the user" in a.peer_notice.text()
    assert a.establish_button.isEnabled() and not a.cancel_button.isEnabled()


def test_the_listener_may_use_every_interface_but_the_peer_address_may_not(
    world, wait_for, free_port
):
    a, b = world["a"], world["b"]
    port = free_port()
    b.peer_host_edit.setText("0.0.0.0")  # noqa: S104  (listening on every interface is allowed)
    b.peer_port_spin.setValue(port)
    click(b.listen_button)
    wait_for(lambda: b.listener_badge.text() == "Listening", "Client B to listen")

    a.peer_host_edit.setText("0.0.0.0")  # noqa: S104  (but it is no address to connect to)
    a.peer_port_spin.setValue(port)
    click(a.establish_button)
    assert "listening address" in a.peer_notice.text()
    assert not a._tasks.busy and stage_status(a, Stage.CERTIFICATE_EXCHANGE) == "Pending"

    a.peer_host_edit.setText(LOOPBACK_HOST)
    establish(a, port, wait_for)
    assert stage_status(a, Stage.SESSION_KEY) == "Completed"
