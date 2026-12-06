import contextlib
import re
import signal
import socket
import subprocess
import sys
import threading

import pytest

from core.networking.connection import Connection
from core.networking.constants import LOOPBACK_HOST
from core.networking.exceptions import NetworkError

PROCESS_LIMIT_SECONDS = 90
STOP_WAIT_SECONDS = 20
FINGERPRINT = re.compile(r"fingerprint[^:]*: ([0-9a-f]{64})")

pytestmark = pytest.mark.skipif(
    sys.platform == "win32", reason="Ctrl+C is sent to the processes as SIGINT"
)


def free_port():
    with socket.socket() as probe:
        probe.bind((LOOPBACK_HOST, 0))
        return probe.getsockname()[1]


class Program:
    """A real `python -m ...` process that is driven through its standard input and output."""

    def __init__(self, module, project_root, *arguments):
        self.process = subprocess.Popen(
            [sys.executable, "-m", module, *arguments],
            cwd=project_root,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        self.output = []

    def read_until(self, marker):
        for line in iter(self.process.stdout.readline, ""):
            self.output.append(line)
            if marker in line:
                return line
        pytest.fail(f"{marker!r} was not printed. Output so far: {self.output}")

    def press_enter(self):
        self.process.stdin.write("\n")
        self.process.stdin.flush()

    def interrupt(self):
        self.process.send_signal(signal.SIGINT)
        return self.process.wait(timeout=STOP_WAIT_SECONDS)

    def finish(self):
        self.output.extend(self.process.stdout.readlines())
        return self.process.wait(timeout=STOP_WAIT_SECONDS)

    def errors(self):
        return self.process.stderr.read()

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            stream.close()


@contextlib.contextmanager
def programs():
    started = []
    watchdog = threading.Timer(PROCESS_LIMIT_SECONDS, lambda: [p.process.kill() for p in started])
    watchdog.start()
    try:
        yield started
    finally:
        watchdog.cancel()
        for program in started:
            program.close()


def test_the_manual_enrollment_flow_with_the_real_programs(tmp_path, project_root):
    ca_port, responder_port = free_port(), free_port()
    config = tmp_path / "settings.toml"
    ca_certificate = tmp_path / "ca.pem"
    base = f"[certificate_authority]\nport = {ca_port}\n\n[client_b]\nport = {responder_port}\n\n"
    config.write_text(base, encoding="utf-8")
    arguments = ("--config", str(config))

    with programs() as started:
        # 1-2. The clients start, create their keys and show their fingerprints.
        client_b = Program("apps.client_b", project_root, *arguments)
        client_a = Program("apps.client_a", project_root, *arguments)
        started.extend([client_b, client_a])
        fingerprint_b = FINGERPRINT.search(client_b.read_until("Public key fingerprint")).group(1)
        fingerprint_a = FINGERPRINT.search(client_a.read_until("Public key fingerprint")).group(1)

        # 3-4. The operator checks the fingerprints and adds them to the CA settings.
        enrolled = (
            f'[enrolled_clients]\nclient-a = "{fingerprint_a}"\nclient-b = "{fingerprint_b}"\n\n'
        )
        config.write_text(base + enrolled, encoding="utf-8")

        # 5. The CA starts and writes its public certificate.
        ca = Program(
            "apps.certificate_authority",
            project_root,
            *arguments,
            "--export-ca-certificate",
            str(ca_certificate),
        )
        started.append(ca)
        ca_fingerprint = FINGERPRINT.search(ca.read_until("CA certificate fingerprint")).group(1)
        ca.read_until("Press Ctrl+C")

        # 6. The trusted CA certificate and its fingerprint reach the clients.
        trust = (
            f'[trust]\nca_certificate = "{ca_certificate.as_posix()}"\n'
            f'ca_fingerprint = "{ca_fingerprint}"\n'
        )
        config.write_text(base + enrolled + trust, encoding="utf-8")

        # 7. With the user's confirmation, the clients go on. Neither client is restarted.
        client_b.press_enter()
        client_b.read_until("Certificate received and verified")
        client_b.read_until("Waiting for client-a")
        client_a.press_enter()
        client_a.read_until("Certificate received and verified")
        client_a.read_until("press Enter to exchange certificates")
        client_a.press_enter()

        assert client_a.finish() == 0
        exchange_a = "".join(client_a.output)
        client_b.read_until("Certificate exchange complete")
        exchange_b = FINGERPRINT.search(client_b.read_until("public key fingerprint")).group(1)

        # 8. The Master Key protocol follows on the same connection. A can only say that it sent
        # the key, B says that it accepted it. Neither prints the key.
        for line in ("Master key exchange started", "Nonce challenge verified", "Master key sent"):
            assert line in exchange_a
        assert "Master key accepted" not in exchange_a
        client_b.read_until("Master key exchange started")
        client_b.read_until("Nonce challenge verified")
        client_b.read_until("Master key signature verified")
        client_b.read_until("Master key accepted")

        # 9. The Session Key protocol follows on the same connection. B accepts Ks only after
        # the confirmation of A. A can only say that it sent the confirmation.
        for line in (
            "Session key exchange started",
            "Master key possession verified",
            "Session key received",
            "Session key confirmation sent",
        ):
            assert line in exchange_a
        assert "Session key accepted" not in exchange_a
        client_b.read_until("Session key exchange started")
        client_b.read_until("Session key sent")
        client_b.read_until("Session key confirmation verified")
        client_b.read_until("Session key accepted")

        # Each client verified the certificate that holds the key of the other client.
        assert (
            f"public key fingerprint: {fingerprint_b}"
            in exchange_a.split("Certificate exchange")[-1]
        )
        assert exchange_b == fingerprint_a

        assert client_b.interrupt() == 0
        assert ca.interrupt() == 0
        known = {fingerprint_a, fingerprint_b, ca_fingerprint}
        for program in (client_a, client_b, ca):
            program.output.extend(program.process.stdout.readlines())
            text = "".join(program.output)
            assert program.errors() == ""
            assert "PRIVATE KEY" not in text
            # No 256-bit value except the public fingerprints is printed (so not Km either).
            assert set(re.findall(r"\b[0-9a-f]{64}\b", text)) <= known
            assert not re.findall(r"[A-Za-z0-9+/]{43}=", text)

    with pytest.raises(NetworkError):
        Connection.connect(LOOPBACK_HOST, ca_port, timeout=STOP_WAIT_SECONDS)
    with pytest.raises(NetworkError):
        Connection.connect(LOOPBACK_HOST, responder_port, timeout=STOP_WAIT_SECONDS)
