from pathlib import Path

import pytest

from apps.certificate_authority.settings import SettingsError
from apps.client_common.settings import (
    PROJECT_ROOT,
    ROLE_A,
    ROLE_B,
    ClientSettings,
    load_client_settings,
)

FINGERPRINT = "ab" * 32


def write(tmp_path, text):
    path = tmp_path / "settings.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_example_settings_work_for_both_clients(project_root):
    path = project_root / "config" / "settings.example.toml"

    client_a = load_client_settings(path, ROLE_A)
    client_b = load_client_settings(path, ROLE_B)

    assert (client_a.subject_id, client_a.expected_peer_id) == ("client-a", "client-b")
    assert (client_b.subject_id, client_b.expected_peer_id) == ("client-b", "client-a")
    for settings in (client_a, client_b):
        assert (settings.ca_host, settings.ca_port) == ("127.0.0.1", 9400)
        assert (settings.responder_host, settings.responder_port) == ("127.0.0.1", 9401)
        assert settings.ca_certificate_path == PROJECT_ROOT / "runtime" / "ca.pem"
        assert settings.ca_fingerprint is None


def test_all_settings_are_read(tmp_path):
    path = write(
        tmp_path,
        f"""
        [certificate_authority]
        host = "192.168.1.20"
        port = 9500
        timeout_seconds = 2.5

        [client_b]
        subject_id = "client-b"
        expected_peer_id = "client-a"
        host = "192.168.1.30"
        port = 9600

        [trust]
        ca_certificate = "/somewhere/ca.pem"
        ca_fingerprint = "{FINGERPRINT.upper()}"
        """,
    )

    assert load_client_settings(path, ROLE_B) == ClientSettings(
        role=ROLE_B,
        subject_id="client-b",
        expected_peer_id="client-a",
        ca_host="192.168.1.20",
        ca_port=9500,
        responder_host="192.168.1.30",
        responder_port=9600,
        timeout_seconds=2.5,
        ca_certificate_path=Path("/somewhere/ca.pem"),
        ca_fingerprint=FINGERPRINT,
    )


def test_client_a_connects_to_the_address_of_client_b(tmp_path):
    path = write(tmp_path, '[client_b]\nhost = "10.0.0.7"\nport = 9700\n')

    settings = load_client_settings(path, ROLE_A)

    assert (settings.responder_host, settings.responder_port) == ("10.0.0.7", 9700)


def test_an_empty_file_gives_the_defaults_and_no_trust(tmp_path):
    settings = load_client_settings(write(tmp_path, ""), ROLE_A)

    assert (settings.subject_id, settings.expected_peer_id) == ("client-a", "client-b")
    assert settings.ca_certificate_path is None
    assert settings.ca_fingerprint is None


INVALID_SETTINGS = {
    "not-toml": "host = ",
    "role-not-a-table": "client_a = 5",
    "trust-not-a-table": "trust = 5",
    "unknown-key-in-role": "[client_a]\nprot = 1",
    "address-in-client-a": '[client_a]\nhost = "127.0.0.1"',
    "unknown-key-in-trust": "[trust]\nca_path = 1",
    "bad-subject-id": '[client_a]\nsubject_id = "bad id"',
    "bad-peer-id": '[client_a]\nexpected_peer_id = ""',
    "ca-host-empty": '[certificate_authority]\nhost = ""',
    "ca-port-text": '[certificate_authority]\nport = "9400"',
    "ca-port-too-large": "[certificate_authority]\nport = 70000",
    "ca-port-bool": "[certificate_authority]\nport = true",
    "timeout-zero": "[certificate_authority]\ntimeout_seconds = 0",
    "timeout-text": '[certificate_authority]\ntimeout_seconds = "10"',
    "timeout-too-long": "[certificate_authority]\ntimeout_seconds = 3601",
    "responder-port-negative": "[client_b]\nport = -1",
    "responder-host-number": "[client_b]\nhost = 5",
    "ca-certificate-empty": '[trust]\nca_certificate = ""',
    "ca-certificate-number": "[trust]\nca_certificate = 5",
    "fingerprint-short": '[trust]\nca_fingerprint = "abcd"',
    "fingerprint-not-hex": f'[trust]\nca_fingerprint = "{"g" * 64}"',
    "fingerprint-number": "[trust]\nca_fingerprint = 5",
}


@pytest.mark.parametrize("text", INVALID_SETTINGS.values(), ids=INVALID_SETTINGS.keys())
def test_invalid_settings_are_rejected(tmp_path, text):
    with pytest.raises(SettingsError):
        load_client_settings(write(tmp_path, text), ROLE_A)


def test_a_missing_settings_file_is_rejected(tmp_path):
    with pytest.raises(SettingsError, match="cannot read"):
        load_client_settings(tmp_path / "missing.toml", ROLE_B)
