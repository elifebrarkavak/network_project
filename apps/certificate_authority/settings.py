import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from core.certificates.constants import (
    DEFAULT_CLIENT_VALIDITY_DAYS,
    FINGERPRINT_PATTERN,
    MAX_CLIENT_VALIDITY_DAYS,
)
from core.certificates.exceptions import EnrollmentTableError
from core.certificates.validation import is_valid_subject_id, validate_enrollment_table
from core.networking.constants import (
    DEFAULT_MAX_CONNECTIONS,
    DEFAULT_TIMEOUT_SECONDS,
    LOOPBACK_HOST,
)

DEFAULT_PORT = 9400
MAX_PORT = 65535
MAX_TIMEOUT_SECONDS = 3600
MAX_CONNECTIONS_LIMIT = 1000

SETTINGS_SECTION = "certificate_authority"
ENROLLED_CLIENTS_SECTION = "enrolled_clients"
KNOWN_SETTINGS = frozenset(
    {"host", "port", "timeout_seconds", "max_connections", "client_validity_days"}
)


class SettingsError(Exception):
    """The settings file is missing or invalid."""


@dataclass(frozen=True)
class CASettings:
    host: str = LOOPBACK_HOST
    port: int = DEFAULT_PORT
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    max_connections: int = DEFAULT_MAX_CONNECTIONS
    client_validity_days: int = DEFAULT_CLIENT_VALIDITY_DAYS
    enrolled_clients: Mapping[str, str] = field(default_factory=dict)


def _is_integer(value: object) -> bool:
    return type(value) is int


def _is_number(value: object) -> bool:
    return type(value) in (int, float)


def _read_table(document: Mapping[str, object], name: str) -> Mapping[str, object]:
    table = document.get(name, {})
    if not isinstance(table, dict):
        raise SettingsError(f"[{name}] must be a table")
    return table


def _enrolled_clients(table: Mapping[str, object]) -> dict[str, str]:
    enrolled = {}
    for subject_id, fingerprint in table.items():
        if not is_valid_subject_id(subject_id):
            raise SettingsError(
                f"invalid client ID in [{ENROLLED_CLIENTS_SECTION}]: {subject_id!r}"
            )
        fingerprint = fingerprint.lower() if isinstance(fingerprint, str) else fingerprint
        if not isinstance(fingerprint, str) or not FINGERPRINT_PATTERN.fullmatch(fingerprint):
            raise SettingsError(f"the fingerprint of {subject_id} must be 64 hexadecimal digits")
        enrolled[subject_id] = fingerprint
    try:
        validate_enrollment_table(enrolled)  # placeholders and shared keys are refused
    except EnrollmentTableError as error:
        raise SettingsError(f"[{ENROLLED_CLIENTS_SECTION}]: {error}") from None
    return enrolled


def load_settings(path: Path) -> CASettings:
    try:
        with path.open("rb") as file:
            document = tomllib.load(file)
    except OSError:
        raise SettingsError(f"cannot read the settings file {path}") from None
    except tomllib.TOMLDecodeError as error:
        raise SettingsError(f"{path} is not valid TOML: {error}") from None

    section = _read_table(document, SETTINGS_SECTION)
    defaults = CASettings()
    unknown = set(section) - KNOWN_SETTINGS
    if unknown:
        raise SettingsError(f"unknown settings in [{SETTINGS_SECTION}]: {sorted(unknown)}")

    settings = CASettings(
        host=section.get("host", defaults.host),
        port=section.get("port", defaults.port),
        timeout_seconds=section.get("timeout_seconds", defaults.timeout_seconds),
        max_connections=section.get("max_connections", defaults.max_connections),
        client_validity_days=section.get("client_validity_days", defaults.client_validity_days),
        enrolled_clients=_enrolled_clients(_read_table(document, ENROLLED_CLIENTS_SECTION)),
    )
    _validate(settings)
    return settings


def _validate(settings: CASettings) -> None:
    if not isinstance(settings.host, str) or not settings.host:
        raise SettingsError("host must be a non-empty text")
    if not _is_integer(settings.port) or not 0 <= settings.port <= MAX_PORT:
        raise SettingsError(f"port must be an integer from 0 to {MAX_PORT}")
    if (
        not _is_number(settings.timeout_seconds)
        or not 0 < settings.timeout_seconds <= MAX_TIMEOUT_SECONDS
    ):
        raise SettingsError(
            f"timeout_seconds must be a number above 0 and up to {MAX_TIMEOUT_SECONDS}"
        )
    if (
        not _is_integer(settings.max_connections)
        or not 1 <= settings.max_connections <= MAX_CONNECTIONS_LIMIT
    ):
        raise SettingsError(f"max_connections must be an integer from 1 to {MAX_CONNECTIONS_LIMIT}")
    if (
        not _is_integer(settings.client_validity_days)
        or not 1 <= settings.client_validity_days <= MAX_CLIENT_VALIDITY_DAYS
    ):
        raise SettingsError(
            f"client_validity_days must be an integer from 1 to {MAX_CLIENT_VALIDITY_DAYS}"
        )
