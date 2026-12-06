import argparse
import dataclasses
import sys
import threading
from pathlib import Path

from apps.certificate_authority.server import create_server
from apps.certificate_authority.settings import MAX_PORT, SettingsError, load_settings
from core.certificates.authority import CertificateAuthority
from core.certificates.serialization import certificate_to_pem
from core.networking.exceptions import NetworkError

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "settings.toml"
EXIT_OK = 0
EXIT_RUNTIME_ERROR = 1
EXIT_CONFIG_ERROR = 2
STOP_CHECK_SECONDS = 1.0


def _port(text: str) -> int:
    port = int(text)
    if not 0 <= port <= MAX_PORT:
        raise argparse.ArgumentTypeError(f"port must be from 0 to {MAX_PORT}")
    return port


def _parse_arguments(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python -m apps.certificate_authority",
        description="Run the Certificate Authority. Stop it with Ctrl+C.",
    )
    parser.add_argument("--config", type=Path, default=DEFAULT_CONFIG_PATH, help="settings file")
    parser.add_argument("--host", help="address to listen on (overrides the settings)")
    parser.add_argument("--port", type=_port, help="port to listen on (overrides the settings)")
    parser.add_argument(
        "--export-ca-certificate", type=Path, metavar="PATH", help="write the public CA certificate"
    )
    parser.add_argument("--gui", action="store_true", help="open the graphical window instead")
    return parser.parse_args(argv)


def _say(text: str, *, error: bool = False) -> None:
    print(text, file=sys.stderr if error else sys.stdout, flush=True)


def main(argv: list[str] | None = None, stop_event: threading.Event | None = None) -> int:
    """Start the CA and serve until `stop_event` is set or Ctrl+C is pressed."""
    arguments = _parse_arguments(argv)
    if arguments.gui:
        from ui.certificate_authority.main_window import run_gui  # Qt is loaded only for --gui

        return run_gui(arguments.config)
    try:
        settings = load_settings(arguments.config)
    except SettingsError as error:
        _say(f"Configuration error: {error}", error=True)
        return EXIT_CONFIG_ERROR
    if arguments.host is not None:
        settings = dataclasses.replace(settings, host=arguments.host)
    if arguments.port is not None:
        settings = dataclasses.replace(settings, port=arguments.port)

    authority = CertificateAuthority(settings.enrolled_clients, settings.client_validity_days)
    if arguments.export_ca_certificate is not None:
        try:
            arguments.export_ca_certificate.parent.mkdir(parents=True, exist_ok=True)
            arguments.export_ca_certificate.write_bytes(certificate_to_pem(authority.certificate))
        except OSError as error:
            _say(f"Cannot write {arguments.export_ca_certificate}: {error.strerror}", error=True)
            return EXIT_RUNTIME_ERROR
        _say(f"Public CA certificate written to {arguments.export_ca_certificate}")

    server = create_server(settings, authority)
    try:
        server.start()
    except NetworkError as error:
        _say(f"Cannot start the server: {error}", error=True)
        return EXIT_RUNTIME_ERROR
    host, port = server.address
    _say(f"Certificate Authority listening on {host}:{port}")
    _say(f"CA certificate fingerprint (SHA-256 of the DER public key): {authority.fingerprint}")
    _say(f"Enrolled clients: {len(settings.enrolled_clients)}. Press Ctrl+C to stop.")

    stop_event = stop_event or threading.Event()
    try:
        while not stop_event.wait(STOP_CHECK_SECONDS):
            pass
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
    _say("Certificate Authority stopped.")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
