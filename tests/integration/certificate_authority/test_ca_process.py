import re
import signal
import subprocess
import sys
import threading

import pytest

from core.certificates.requests import create_certificate_request
from core.certificates.serialization import load_certificate_pem
from core.crypto.hashing import public_key_fingerprint
from core.networking.connection import Connection
from core.networking.constants import LOOPBACK_HOST
from core.networking.exceptions import NetworkError
from core.protocols.certificate_request import request_certificate

PROCESS_LIMIT_SECONDS = 30
STOP_WAIT_SECONDS = 15
READY_MARKER = "Press Ctrl+C"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="Ctrl+C is sent to the process as SIGINT"
)


def test_the_ca_process_serves_a_client_and_stops_on_ctrl_c(
    tmp_path, project_root, enrolled_clients, client_a_key
):
    config = tmp_path / "settings.toml"
    enrolled = [f'{client} = "{value}"' for client, value in enrolled_clients.items()]
    config.write_text("[enrolled_clients]\n" + "\n".join(enrolled), encoding="utf-8")
    exported = tmp_path / "ca.pem"
    command = [
        sys.executable,
        "-m",
        "apps.certificate_authority",
        "--config",
        str(config),
        "--port",
        "0",
        "--export-ca-certificate",
        str(exported),
    ]

    with subprocess.Popen(
        command, cwd=project_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    ) as process:
        watchdog = threading.Timer(PROCESS_LIMIT_SECONDS, process.kill)
        watchdog.start()
        try:
            startup = []
            for line in iter(process.stdout.readline, ""):
                startup.append(line)
                if READY_MARKER in line:
                    break
            port = int(re.search(rf"listening on {LOOPBACK_HOST}:(\d+)", "".join(startup)).group(1))
            ca_certificate = load_certificate_pem(exported.read_bytes())

            with Connection.connect(LOOPBACK_HOST, port, timeout=STOP_WAIT_SECONDS) as connection:
                request = create_certificate_request(client_a_key, "client-a")
                certificate = request_certificate(connection, request)
            certificate.verify_directly_issued_by(ca_certificate)
            assert public_key_fingerprint(ca_certificate.public_key()) in "".join(startup)

            process.send_signal(signal.SIGINT)
            exit_code = process.wait(timeout=STOP_WAIT_SECONDS)
            remaining_output = process.stdout.read()
        finally:
            watchdog.cancel()
            process.kill()

    assert exit_code == 0
    assert "stopped" in remaining_output
    with pytest.raises(NetworkError):
        Connection.connect(LOOPBACK_HOST, port, timeout=STOP_WAIT_SECONDS)
