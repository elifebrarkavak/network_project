import tomllib
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from apps.certificate_authority.settings import (
    DEFAULT_PORT,
    MAX_PORT,
    MAX_TIMEOUT_SECONDS,
    SettingsError,
)
from core.certificates.constants import FINGERPRINT_PATTERN
from core.certificates.validation import is_valid_subject_id
from core.networking.constants import DEFAULT_TIMEOUT_SECONDS, LOOPBACK_HOST

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CONFIG_PATH = PROJECT_ROOT / "config" / "settings.toml"
DEFAULT_RESPONDER_PORT = 9401

ROLE_A = "client_a"
ROLE_B = "client_b"
DEFAULT_IDS = {ROLE_A: ("client-a", "client-b"), ROLE_B: ("client-b", "client-a")}


@dataclass(frozen=True)
class ClientSettings:
    """Settings of Client A (initiator) or Client B (responder).

    Client B listens on responder_host:responder_port and Client A connects there.
    The trusted CA certificate and its fingerprint may be missing at start-up: the user adds them
    after the CA is running, and the settings are read again.
    """

    role: str
    subject_id: str
    expected_peer_id: str
    ca_host: str = LOOPBACK_HOST
    ca_port: int = DEFAULT_PORT
    responder_host: str = LOOPBACK_HOST
    responder_port: int = DEFAULT_RESPONDER_PORT
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    ca_certificate_path: Path | None = None
    ca_fingerprint: str | None = None


def _table(
    document: Mapping[str, object], name: str, allowed: set[str] | None = None
) -> Mapping[str, object]:
    table = document.get(name, {})
    if not isinstance(table, dict):
        raise SettingsError(f"[{name}] must be a table")
    unknown = set(table) - allowed if allowed is not None else set()
    if unknown:
        raise SettingsError(f"unknown settings in [{name}]: {sorted(unknown)}")
    return table


def _host(value: object, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise SettingsError(f"{name} must be a non-empty text")
    return value


def _port(value: object, name: str) -> int:
    if type(value) is not int or not 0 <= value <= MAX_PORT:
        raise SettingsError(f"{name} must be an integer from 0 to {MAX_PORT}")
    return value


def _timeout(value: object) -> float:
    if type(value) not in (int, float) or not 0 < value <= MAX_TIMEOUT_SECONDS:
        raise SettingsError(f"timeout_seconds must be above 0 and up to {MAX_TIMEOUT_SECONDS}")
    return value


def _subject_id(value: object, name: str) -> str:
    if not is_valid_subject_id(value):
        raise SettingsError(f"{name} is not a valid client ID")
    return value


def load_client_settings(path: Path, role: str) -> ClientSettings:
    try:
        with path.open("rb") as file:
            document = tomllib.load(file)
    except OSError:
        raise SettingsError(f"cannot read the settings file {path}") from None
    except tomllib.TOMLDecodeError as error:
        raise SettingsError(f"{path} is not valid TOML: {error}") from None

    identity = {"subject_id", "expected_peer_id"}
    own = _table(document, role, identity | {"host", "port"} if role == ROLE_B else identity)
    ca = _table(document, "certificate_authority")
    responder = _table(document, ROLE_B)
    trust = _table(document, "trust", {"ca_certificate", "ca_fingerprint"})
    default_id, default_peer_id = DEFAULT_IDS[role]

    ca_certificate = trust.get("ca_certificate")
    if ca_certificate is not None:
        if not isinstance(ca_certificate, str) or not ca_certificate:
            raise SettingsError("ca_certificate must be a path as text")
        ca_certificate = PROJECT_ROOT / ca_certificate
    fingerprint = trust.get("ca_fingerprint")
    if fingerprint is not None:
        fingerprint = fingerprint.lower() if isinstance(fingerprint, str) else fingerprint
        if not isinstance(fingerprint, str) or not FINGERPRINT_PATTERN.fullmatch(fingerprint):
            raise SettingsError("ca_fingerprint must be 64 hexadecimal digits")

    return ClientSettings(
        role=role,
        subject_id=_subject_id(own.get("subject_id", default_id), "subject_id"),
        expected_peer_id=_subject_id(
            own.get("expected_peer_id", default_peer_id), "expected_peer_id"
        ),
        ca_host=_host(ca.get("host", LOOPBACK_HOST), "the CA host"),
        ca_port=_port(ca.get("port", DEFAULT_PORT), "the CA port"),
        responder_host=_host(responder.get("host", LOOPBACK_HOST), "the Client B host"),
        responder_port=_port(responder.get("port", DEFAULT_RESPONDER_PORT), "the Client B port"),
        timeout_seconds=_timeout(ca.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)),
        ca_certificate_path=ca_certificate,
        ca_fingerprint=fingerprint,
    )
