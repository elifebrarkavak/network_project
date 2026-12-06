import argparse
import sys
import threading
from collections.abc import Callable
from pathlib import Path

from cryptography import x509

from apps.certificate_authority.settings import SettingsError
from apps.client_common.service import Client
from apps.client_common.settings import (
    DEFAULT_CONFIG_PATH,
    ROLE_A,
    load_client_settings,
)
from core.certificates.exceptions import CertificateError
from core.crypto.exceptions import CryptoError
from core.crypto.hashing import public_key_fingerprint
from core.networking.exceptions import NetworkError
from core.protocols.exceptions import ProtocolError
from core.protocols.master_key_exchange import MasterKeyResult
from core.protocols.session_key_exchange import EstablishedKeys

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_CONFIG_ERROR = 2
STOP_CHECK_SECONDS = 1.0
EXPECTED_FAILURES = (SettingsError, CertificateError, CryptoError, NetworkError, ProtocolError)


def _say(text: str, *, error: bool = False) -> None:
    print(text, file=sys.stderr if error else sys.stdout, flush=True)


def _describe(certificate: x509.Certificate) -> str:
    fingerprint = public_key_fingerprint(certificate.public_key())
    return (
        f"  subject: {certificate.subject.rfc4514_string()}, "
        f"issuer: {certificate.issuer.rfc4514_string()}\n"
        f"  serial number: {certificate.serial_number:x}\n"
        f"  valid from {certificate.not_valid_before_utc:%Y-%m-%d %H:%M}Z "
        f"to {certificate.not_valid_after_utc:%Y-%m-%d %H:%M}Z\n"
        f"  public key fingerprint: {fingerprint}"
    )


def _report_exchange(result: x509.Certificate | Exception) -> None:
    if isinstance(result, Exception):
        _say(f"A certificate exchange failed: {result}", error=True)
    else:
        _say(
            f"Certificate exchange complete. Verified certificate of the peer:\n{_describe(result)}"
        )


def _report_master_key(result: MasterKeyResult | Exception) -> None:
    """Success is reported by the progress lines. The key itself is never shown."""
    if isinstance(result, Exception):
        _say(f"Protocol failed: {result}", error=True)


def _report_session_key(result: EstablishedKeys | Exception) -> None:
    """Success is reported by the progress lines. The keys themselves are never shown."""
    if isinstance(result, Exception):
        _say(f"Protocol failed: {result}", error=True)


def _after_confirmation(
    client: Client, config_path: Path, ask: Callable[[str], str], prompt: str, action: Callable
):
    """Wait for the user, read the settings again, run `action`. After a failure the user may retry.

    The key pair of the client stays the same for the whole time, so the client is not restarted.
    """
    while True:
        _say(prompt)
        ask("")
        try:
            client.settings = load_client_settings(config_path, client.settings.role)
            return action()
        except EXPECTED_FAILURES as error:
            _say(
                f"{'Protocol failed' if isinstance(error, ProtocolError) else 'Failed'}: {error}",
                error=True,
            )


def run_client(
    role: str,
    argv: list[str] | None = None,
    *,
    ask: Callable[[str], str] = input,
    stop_event: threading.Event | None = None,
) -> int:
    """Run Client A (initiator) or Client B (responder) from the terminal."""
    parser = argparse.ArgumentParser(prog=f"python -m apps.{role}", description="Stop with Ctrl+C.")
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH, help="settings file")
    parser.add_argument("--gui", action="store_true", help="open the graphical window instead")
    arguments = parser.parse_args(argv)
    config_path = arguments.config
    if arguments.gui:
        from ui.client.main_window import run_gui  # Qt is loaded only for --gui

        return run_gui(role, config_path)
    try:
        settings = load_client_settings(config_path, role)
    except SettingsError as error:
        _say(f"Configuration error: {error}", error=True)
        return EXIT_CONFIG_ERROR

    client = Client(settings)
    server = None
    try:
        _say(f"{settings.subject_id}: RSA-2048 key pair generated. It stays in memory only.")
        _say(f"Public key fingerprint (SHA-256 of the DER public key): {client.fingerprint}")
        _say(
            "Give this fingerprint to the CA operator over a trusted channel. The operator "
            "adds it to [enrolled_clients], starts the CA and gives you the CA certificate "
            "and its fingerprint."
        )
        certificate = _after_confirmation(
            client,
            config_path,
            ask,
            "Press Enter to request your certificate once [trust] in the settings is filled in "
            "(Ctrl+C quits).",
            client.obtain_certificate,
        )
        _say(f"Certificate received and verified against the trusted CA:\n{_describe(certificate)}")

        if role == ROLE_A:
            _after_confirmation(
                client,
                config_path,
                ask,
                f"Start Client B, then press Enter to exchange certificates and keys "
                f"with {settings.expected_peer_id}.",
                lambda: client.establish_with_peer(_report_exchange, _say),
            )
            return EXIT_OK

        server = client.start_responder(
            _report_exchange, _report_master_key, _say, _report_session_key
        )
        host, port = server.address
        _say(f"Waiting for {settings.expected_peer_id} on {host}:{port}. Press Ctrl+C to stop.")
        stop_event = stop_event or threading.Event()
        while not stop_event.wait(STOP_CHECK_SECONDS):
            pass
        return EXIT_OK
    except KeyboardInterrupt:
        _say("Interrupted.")
        return EXIT_OK
    except EOFError:
        _say("Input closed, stopping.", error=True)
        return EXIT_ERROR
    except NetworkError as error:
        _say(f"Cannot continue: {error}", error=True)
        return EXIT_ERROR
    finally:
        if server is not None:
            server.shutdown()
