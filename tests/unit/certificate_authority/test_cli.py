import re
import socket
import threading

import pytest

from apps.certificate_authority.__main__ import EXIT_CONFIG_ERROR, EXIT_OK, EXIT_RUNTIME_ERROR, main
from core.certificates.serialization import load_certificate_pem
from core.crypto.hashing import public_key_fingerprint
from core.networking.constants import LOOPBACK_HOST


@pytest.fixture
def config(tmp_path, enrolled_clients):
    lines = ["[certificate_authority]", 'host = "127.0.0.1"', "port = 9400", "[enrolled_clients]"]
    lines += [f'{client} = "{fingerprint}"' for client, fingerprint in enrolled_clients.items()]
    path = tmp_path / "settings.toml"
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


class InterruptedEvent:
    def wait(self, timeout=None):
        raise KeyboardInterrupt


def stopped_event():
    event = threading.Event()
    event.set()
    return event


def no_server_threads():
    return not [t for t in threading.enumerate() if t.name.startswith("netsec-")]


def test_ca_starts_exports_its_certificate_and_stops(config, tmp_path, capsys):
    exported = tmp_path / "new-folder" / "ca.pem"
    arguments = ["--config", str(config), "--port", "0", "--export-ca-certificate", str(exported)]

    code = main(arguments, stop_event=stopped_event())

    output = capsys.readouterr().out
    certificate = load_certificate_pem(exported.read_bytes())
    port = int(re.search(r"listening on 127\.0\.0\.1:(\d+)", output).group(1))
    assert code == EXIT_OK
    assert port not in (0, 9400)
    assert public_key_fingerprint(certificate.public_key()) in output
    assert "Enrolled clients: 2" in output
    assert "stopped" in output
    assert no_server_threads()


def test_host_and_port_can_be_overridden(config, capsys):
    main(["--config", str(config), "--host", LOOPBACK_HOST, "--port", "0"], stopped_event())

    assert f"listening on {LOOPBACK_HOST}:" in capsys.readouterr().out


def test_ctrl_c_stops_the_server_cleanly(config, capsys):
    code = main(["--config", str(config), "--port", "0"], stop_event=InterruptedEvent())

    assert code == EXIT_OK
    assert "stopped" in capsys.readouterr().out
    assert no_server_threads()


def test_invalid_configuration_is_reported(tmp_path, capsys):
    code = main(["--config", str(tmp_path / "missing.toml")], stopped_event())

    assert code == EXIT_CONFIG_ERROR
    assert "Configuration error" in capsys.readouterr().err


def test_a_used_port_is_reported(config, capsys):
    with socket.socket() as occupied:
        occupied.bind((LOOPBACK_HOST, 0))
        occupied.listen()
        port = str(occupied.getsockname()[1])

        code = main(["--config", str(config), "--port", port], stopped_event())

    assert code == EXIT_RUNTIME_ERROR
    assert "Cannot start the server" in capsys.readouterr().err
    assert no_server_threads()


def test_an_unwritable_export_path_is_reported(config, tmp_path, capsys):
    blocker = tmp_path / "blocker"
    blocker.write_text("a file, so it cannot be a folder")
    target = blocker / "ca.pem"

    code = main(["--config", str(config), "--export-ca-certificate", str(target)], stopped_event())

    assert code == EXIT_RUNTIME_ERROR
    assert "Cannot write" in capsys.readouterr().err


def test_an_invalid_port_argument_is_refused(config):
    with pytest.raises(SystemExit):
        main(["--config", str(config), "--port", "70000"], stopped_event())


@pytest.mark.parametrize("fingerprint_b", ["ab" * 32, "0" * 64], ids=["shared-key", "placeholder"])
def test_the_command_line_refuses_a_bad_enrollment_table(tmp_path, capsys, fingerprint_b):
    path = tmp_path / "settings.toml"
    path.write_text(
        f'[enrolled_clients]\nclient-a = "{"ab" * 32}"\nclient-b = "{fingerprint_b}"\n',
        encoding="utf-8",
    )

    code = main(["--config", str(path), "--port", "0"], stopped_event())

    assert code == EXIT_CONFIG_ERROR
    assert "Configuration error" in capsys.readouterr().err
    assert no_server_threads()  # nothing was started
