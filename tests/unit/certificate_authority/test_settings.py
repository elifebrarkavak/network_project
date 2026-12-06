import pytest

from apps.certificate_authority.settings import CASettings, SettingsError, load_settings

FINGERPRINT = "ab" * 32


def write(tmp_path, text):
    path = tmp_path / "settings.toml"
    path.write_text(text, encoding="utf-8")
    return path


def test_example_settings_file_is_valid(project_root):
    settings = load_settings(project_root / "config" / "settings.example.toml")

    assert (settings.host, settings.port) == ("127.0.0.1", 9400)
    assert settings.timeout_seconds == 10
    assert settings.max_connections == 8
    assert settings.client_validity_days == 30
    assert settings.enrolled_clients == {}  # the example enrolls nobody: the CA certifies nobody


def test_all_settings_are_read(tmp_path):
    path = write(
        tmp_path,
        f"""
        [certificate_authority]
        host = "192.168.1.20"
        port = 9500
        timeout_seconds = 2.5
        max_connections = 3
        client_validity_days = 7

        [enrolled_clients]
        client-a = "{FINGERPRINT}"
        """,
    )

    assert load_settings(path) == CASettings(
        host="192.168.1.20",
        port=9500,
        timeout_seconds=2.5,
        max_connections=3,
        client_validity_days=7,
        enrolled_clients={"client-a": FINGERPRINT},
    )


def test_missing_settings_use_defaults_and_certify_nobody(tmp_path):
    assert load_settings(write(tmp_path, "")) == CASettings()
    assert CASettings().enrolled_clients == {}


def test_fingerprints_are_normalized_to_lowercase(tmp_path):
    path = write(tmp_path, f'[enrolled_clients]\nclient-a = "{FINGERPRINT.upper()}"\n')

    assert load_settings(path).enrolled_clients == {"client-a": FINGERPRINT}


INVALID_SETTINGS = {
    "not-toml": "host = ",
    "section-not-a-table": "certificate_authority = 5",
    "unknown-setting": "[certificate_authority]\nprot = 1",
    "empty-host": '[certificate_authority]\nhost = ""',
    "host-number": "[certificate_authority]\nhost = 5",
    "port-text": '[certificate_authority]\nport = "9400"',
    "port-too-large": "[certificate_authority]\nport = 70000",
    "port-negative": "[certificate_authority]\nport = -1",
    "port-bool": "[certificate_authority]\nport = true",
    "port-float": "[certificate_authority]\nport = 9400.5",
    "timeout-zero": "[certificate_authority]\ntimeout_seconds = 0",
    "timeout-negative": "[certificate_authority]\ntimeout_seconds = -3",
    "timeout-text": '[certificate_authority]\ntimeout_seconds = "10"',
    "timeout-bool": "[certificate_authority]\ntimeout_seconds = true",
    "timeout-too-long": "[certificate_authority]\ntimeout_seconds = 3601",
    "connections-zero": "[certificate_authority]\nmax_connections = 0",
    "connections-too-many": "[certificate_authority]\nmax_connections = 1001",
    "connections-float": "[certificate_authority]\nmax_connections = 2.5",
    "validity-zero": "[certificate_authority]\nclient_validity_days = 0",
    "validity-too-long": "[certificate_authority]\nclient_validity_days = 366",
    "validity-text": '[certificate_authority]\nclient_validity_days = "30"',
    "enrolled-not-a-table": "enrolled_clients = 5",
    "enrolled-bad-id": f'[enrolled_clients]\n"bad id" = "{FINGERPRINT}"',
    "enrolled-short-fingerprint": '[enrolled_clients]\nclient-a = "abcd"',
    "enrolled-not-hex": f'[enrolled_clients]\nclient-a = "{"g" * 64}"',
    "enrolled-number": "[enrolled_clients]\nclient-a = 5",
}


@pytest.mark.parametrize("text", INVALID_SETTINGS.values(), ids=INVALID_SETTINGS.keys())
def test_invalid_settings_are_rejected(tmp_path, text):
    with pytest.raises(SettingsError):
        load_settings(write(tmp_path, text))


def test_unreadable_settings_file_is_rejected(tmp_path):
    with pytest.raises(SettingsError, match="cannot read"):
        load_settings(tmp_path / "missing.toml")
    with pytest.raises(SettingsError, match="cannot read"):
        load_settings(tmp_path)


@pytest.mark.parametrize(
    "table, message",
    [
        (f'client-a = "{FINGERPRINT}"\nclient-b = "{FINGERPRINT}"', "same public key fingerprint"),
        (f'client-a = "{FINGERPRINT}"\nclient-b = "{FINGERPRINT.upper()}"', "same public key"),
        (f'client-a = "{"0" * 64}"', "all-zero placeholder"),
        (f'client-a = "{FINGERPRINT}"\nclient-b = "{"0" * 64}"', "all-zero placeholder"),
    ],
)
def test_one_key_for_two_ids_and_the_zero_placeholder_are_refused(tmp_path, table, message):
    with pytest.raises(SettingsError, match=message):
        load_settings(write(tmp_path, f"[enrolled_clients]\n{table}\n"))


def test_distinct_keys_for_distinct_ids_are_accepted(tmp_path):
    table = f'client-a = "{FINGERPRINT}"\nclient-b = "{"cd" * 32}"'

    settings = load_settings(write(tmp_path, f"[enrolled_clients]\n{table}\n"))

    assert set(settings.enrolled_clients) == {"client-a", "client-b"}
