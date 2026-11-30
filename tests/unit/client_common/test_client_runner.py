import re

import pytest

from apps.client_a.__main__ import main as main_a
from apps.client_b.__main__ import main as main_b
from apps.client_common.runner import EXIT_CONFIG_ERROR, EXIT_ERROR, EXIT_OK, run_client
from apps.client_common.settings import ROLE_A, ROLE_B

FINGERPRINT_LINE = re.compile(r"Public key fingerprint .*: ([0-9a-f]{64})")


@pytest.fixture
def config(tmp_path):
    path = tmp_path / "settings.toml"
    path.write_text("", encoding="utf-8")
    return str(path)


def answers(*replies):
    """An `ask` function that returns Enter, then raises each of the given exceptions in turn."""
    pending = list(replies)

    def ask(prompt):
        reply = pending.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        return reply

    ask.remaining = pending
    return ask


@pytest.mark.parametrize("main", [main_a, main_b])
def test_a_missing_configuration_is_reported(tmp_path, capsys, main):
    code = main(["--config", str(tmp_path / "missing.toml")])

    assert code == EXIT_CONFIG_ERROR
    assert "Configuration error" in capsys.readouterr().err


@pytest.mark.parametrize("role", [ROLE_A, ROLE_B])
def test_the_client_shows_its_fingerprint_and_waits_for_the_user(config, capsys, role):
    code = run_client(role, ["--config", config], ask=answers(KeyboardInterrupt()))

    output = capsys.readouterr().out
    assert code == EXIT_OK
    assert len(FINGERPRINT_LINE.findall(output)) == 1
    assert "trusted channel" in output
    assert "Interrupted" in output
    assert "PRIVATE" not in output


def test_a_failed_attempt_can_be_repeated_without_a_new_key(config, capsys):
    ask = answers("", "", KeyboardInterrupt())

    code = run_client(ROLE_A, ["--config", config], ask=ask)

    captured = capsys.readouterr()
    assert code == EXIT_OK
    assert captured.err.count("Failed: set ca_certificate and ca_fingerprint") == 2
    assert len(FINGERPRINT_LINE.findall(captured.out)) == 1
    assert not ask.remaining


def test_a_closed_input_stops_the_client(config, capsys):
    code = run_client(ROLE_B, ["--config", config], ask=answers(EOFError()))

    assert code == EXIT_ERROR
    assert "Input closed" in capsys.readouterr().err


def test_settings_are_read_again_after_the_user_confirms(config, tmp_path, capsys):
    prompts = []

    def ask(prompt):
        prompts.append(prompt)
        if len(prompts) > 1:
            raise KeyboardInterrupt
        (tmp_path / "settings.toml").write_text("[trust]\nca_fingerprint = 5", encoding="utf-8")
        return ""

    code = run_client(ROLE_A, ["--config", config], ask=ask)

    assert code == EXIT_OK
    assert len(prompts) == 2
    assert "ca_fingerprint must be 64 hexadecimal digits" in capsys.readouterr().err
