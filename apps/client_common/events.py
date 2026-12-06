"""What a client window shows about the protocols, without any GUI code.

The backend reports every message that crosses the connection (`trace`) and short progress
sentences (`progress`). This module turns them into stage updates and log lines. Nothing here
invents events: each update is the translation of something the backend reported.
"""

import enum
from dataclasses import dataclass

from apps.client_common.settings import ROLE_A, ROLE_B
from core.protocols.certificate_exchange import CERTIFICATE_EXCHANGE
from core.protocols.master_key_exchange import (
    MASTER_KEY_MESSAGE_1,
    MASTER_KEY_MESSAGE_2,
    MASTER_KEY_MESSAGE_3,
    MASTER_KEY_MESSAGE_4,
)
from core.protocols.session_key_exchange import (
    SESSION_KEY_CONFIRMATION,
    SESSION_KEY_REQUEST,
    SESSION_KEY_RESPONSE,
)

SENT = "sent"
RECEIVED = "received"


class Stage(enum.Enum):
    KEY_GENERATION = "RSA key generation"
    CA_TRUST = "CA trust verification"
    CERTIFICATE_REQUEST = "Certificate request"
    CERTIFICATE_EXCHANGE = "Certificate exchange"
    MASTER_KEY = "Master Key exchange"
    SESSION_KEY = "Session Key exchange"
    SECURE_MESSAGING = "Secure messaging"


class StageStatus(enum.Enum):
    PENDING = "Pending"
    IN_PROGRESS = "In Progress"
    COMPLETED = "Completed"
    FAILED = "Failed"


@dataclass(frozen=True)
class Update:
    """One backend event as a window shows it. `stage` and `status` are None for plain log lines.

    `restart` is True for the first message of a new connection: the stages that belong to a
    connection start again. `detail` is the short text under the stage name.
    """

    text: str
    stage: Stage | None = None
    status: StageStatus | None = None
    level: str = "info"
    detail: str | None = None
    restart: bool = False


CONNECTION_STAGES = (
    Stage.CERTIFICATE_EXCHANGE,
    Stage.MASTER_KEY,
    Stage.SESSION_KEY,
    Stage.SECURE_MESSAGING,
)

_CERTIFICATE_NUMBER = {
    ROLE_A: {SENT: 1, RECEIVED: 2},
    ROLE_B: {RECEIVED: 1, SENT: 2},
}
_PROTOCOL_OF_TYPE = {
    CERTIFICATE_EXCHANGE: (Stage.CERTIFICATE_EXCHANGE, "Certificate Exchange"),
    MASTER_KEY_MESSAGE_1: (Stage.MASTER_KEY, "Master Key"),
    MASTER_KEY_MESSAGE_2: (Stage.MASTER_KEY, "Master Key"),
    MASTER_KEY_MESSAGE_3: (Stage.MASTER_KEY, "Master Key"),
    MASTER_KEY_MESSAGE_4: (Stage.MASTER_KEY, "Master Key"),
    SESSION_KEY_REQUEST: (Stage.SESSION_KEY, "Session Key"),
    SESSION_KEY_RESPONSE: (Stage.SESSION_KEY, "Session Key"),
    SESSION_KEY_CONFIRMATION: (Stage.SESSION_KEY, "Session Key"),
}
_NUMBER_OF_TYPE = {
    MASTER_KEY_MESSAGE_1: 1,
    MASTER_KEY_MESSAGE_2: 2,
    MASTER_KEY_MESSAGE_3: 3,
    MASTER_KEY_MESSAGE_4: 4,
    SESSION_KEY_REQUEST: 1,
    SESSION_KEY_RESPONSE: 2,
    SESSION_KEY_CONFIRMATION: 3,
}


def trace_update(role: str, direction: str, message_type: str) -> Update | None:
    """The update for one message that was sent or received. None for unknown message types."""
    if message_type not in _PROTOCOL_OF_TYPE:
        return None
    stage, name = _PROTOCOL_OF_TYPE[message_type]
    if message_type == CERTIFICATE_EXCHANGE:
        number = _CERTIFICATE_NUMBER[role][direction]
    else:
        number = _NUMBER_OF_TYPE[message_type]
    own, other = ("A", "B") if role == ROLE_A else ("B", "A")
    route = f"{own} → {other}" if direction == SENT else f"{other} → {own}"
    first_of_connection = number == 1 and stage is Stage.CERTIFICATE_EXCHANGE
    return Update(
        f"{name}: Message {number} {direction} ({route})",
        stage,
        StageStatus.IN_PROGRESS,
        restart=first_of_connection,
    )


_PROGRESS = {
    "Master key exchange started": (
        Stage.MASTER_KEY,
        StageStatus.IN_PROGRESS,
        "Master Key: Exchange started",
        None,
    ),
    "Nonce challenge verified": (
        Stage.MASTER_KEY,
        StageStatus.IN_PROGRESS,
        "Master Key: Nonce challenge verified (the peer holds its private key)",
        None,
    ),
    "Master key sent": (
        Stage.MASTER_KEY,
        StageStatus.COMPLETED,
        "Master Key: Key sent (the peer's decision is not visible to A)",
        "Master key sent",
    ),
    "Master key signature verified": (
        Stage.MASTER_KEY,
        StageStatus.IN_PROGRESS,
        "Master Key: Signature verified",
        None,
    ),
    "Master key accepted": (
        Stage.MASTER_KEY,
        StageStatus.COMPLETED,
        "Master Key: Key accepted",
        "Master key accepted",
    ),
    "Session key exchange started": (
        Stage.SESSION_KEY,
        StageStatus.IN_PROGRESS,
        "Session Key: Exchange started",
        None,
    ),
    "Master key possession verified": (
        Stage.SESSION_KEY,
        StageStatus.IN_PROGRESS,
        "Session Key: Response authenticated (the peer holds the Master Key)",
        None,
    ),
    "Session key received": (
        Stage.SESSION_KEY,
        StageStatus.IN_PROGRESS,
        "Session Key: Key received and checked",
        None,
    ),
    "Session key confirmation sent": (
        Stage.SESSION_KEY,
        StageStatus.COMPLETED,
        "Session Key: Confirmation sent (the peer's decision is not visible to A)",
        "Session key confirmation sent",
    ),
    "Session key sent": (
        Stage.SESSION_KEY,
        StageStatus.IN_PROGRESS,
        "Session Key: Key sent",
        None,
    ),
    "Session key confirmation verified": (
        Stage.SESSION_KEY,
        StageStatus.IN_PROGRESS,
        "Session Key: Confirmation verified (the peer holds the Session Key)",
        None,
    ),
    "Session key accepted": (
        Stage.SESSION_KEY,
        StageStatus.COMPLETED,
        "Session Key: Key accepted",
        "Session key accepted",
    ),
}


_PROGRESS.update(
    {
        "Waiting for the secure session ready message": (
            Stage.SECURE_MESSAGING,
            StageStatus.IN_PROGRESS,
            "Secure Messaging: Waiting for the ready message of the peer",
            "Waiting for the ready message of the peer",
        ),
        "Secure session ready message verified": (
            Stage.SECURE_MESSAGING,
            StageStatus.COMPLETED,
            "Secure Messaging: Ready message verified (the peer accepted the Session Key)",
            "Ready message verified: the peer accepted the Session Key",
        ),
        "Secure session ready message sent": (
            Stage.SECURE_MESSAGING,
            StageStatus.COMPLETED,
            "Secure Messaging: Ready message sent",
            "Ready message sent",
        ),
    }
)


def progress_update(text: str) -> Update:
    """The update for a progress sentence of the backend (unknown sentences are plain log lines)."""
    if text not in _PROGRESS:
        return Update(text)
    stage, status, line, detail = _PROGRESS[text]
    level = "success" if status is StageStatus.COMPLETED else "info"
    return Update(line, stage, status, level, detail)


def certificate_verified_update() -> Update:
    return Update(
        "Certificate Exchange: Peer certificate verified",
        Stage.CERTIFICATE_EXCHANGE,
        StageStatus.COMPLETED,
        "success",
        "Peer certificate verified",
    )


def failure_update(stage: Stage | None, message: str) -> Update:
    """A failed stage (or just an error line when no stage was running)."""
    return Update(f"Protocol failed: {message}", stage, StageStatus.FAILED, "error", message)
