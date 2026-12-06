from types import SimpleNamespace

from apps.client_common import runner
from apps.client_common.settings import ROLE_A
from core.protocols.exceptions import MasterKeyExchangeError, SessionKeyExchangeError
from core.protocols.master_key_exchange import HandshakeState, MasterKeyResult
from core.protocols.session_key_exchange import EstablishedKeys, SessionKeyResult, SessionKeyState


def test_a_failed_master_key_exchange_is_reported_as_a_protocol_failure(capsys):
    runner._report_master_key(
        MasterKeyExchangeError("the signature of the master key is not valid")
    )

    captured = capsys.readouterr()
    assert captured.err == "Protocol failed: the signature of the master key is not valid\n"
    assert captured.out == ""


def test_the_master_key_itself_is_never_printed(capsys):
    key = bytes(range(32))

    runner._report_master_key(MasterKeyResult(key, HandshakeState.KEY_ACCEPTED, bytes(32)))

    captured = capsys.readouterr()
    assert captured.out == captured.err == ""
    assert key.hex() not in repr(MasterKeyResult(key, HandshakeState.KEY_ACCEPTED, bytes(32)))


def test_a_protocol_failure_can_be_repeated_after_the_user_confirms(capsys, tmp_path):
    attempts = []

    def action():
        attempts.append(1)
        if len(attempts) == 1:
            raise MasterKeyExchangeError("master key message 2 is not valid")
        return "done"

    client = SimpleNamespace(settings=SimpleNamespace(role=ROLE_A))
    settings_file = tmp_path / "settings.toml"
    settings_file.write_text("", encoding="utf-8")

    result = runner._after_confirmation(
        client, settings_file, lambda prompt: "", "Press Enter", action
    )

    assert result == "done"
    assert len(attempts) == 2
    assert "Protocol failed: master key message 2 is not valid" in capsys.readouterr().err


def test_session_key_failures_are_reported_and_the_keys_are_never_printed(capsys):
    session = SessionKeyResult(bytes(range(32)), SessionKeyState.KEY_ACCEPTED)
    keys = EstablishedKeys(
        MasterKeyResult(bytes(32), HandshakeState.KEY_ACCEPTED, bytes(32)), session
    )

    runner._report_session_key(keys)
    runner._report_session_key(SessionKeyExchangeError("session key message 3 is not valid"))

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "Protocol failed: session key message 3 is not valid\n"
    assert session.session_key.hex() not in repr(keys)
