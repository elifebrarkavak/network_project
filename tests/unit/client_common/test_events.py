from pathlib import Path

import pytest

from apps.client_common import events
from apps.client_common.events import Stage, StageStatus, progress_update, trace_update
from apps.client_common.settings import ROLE_A, ROLE_B
from core.certificates.validation import normalize_fingerprint

ROOT = Path(__file__).resolve().parents[3]


@pytest.mark.parametrize(
    "role, direction, text",
    [
        (ROLE_A, "sent", "Certificate Exchange: Message 1 sent (A → B)"),
        (ROLE_A, "received", "Certificate Exchange: Message 2 received (B → A)"),
        (ROLE_B, "received", "Certificate Exchange: Message 1 received (A → B)"),
        (ROLE_B, "sent", "Certificate Exchange: Message 2 sent (B → A)"),
    ],
)
def test_certificate_messages_are_numbered_by_role_and_direction(role, direction, text):
    update = trace_update(role, direction, "CERTIFICATE_EXCHANGE")

    assert update.text == text
    assert update.stage is Stage.CERTIFICATE_EXCHANGE
    assert update.status is StageStatus.IN_PROGRESS


def test_only_the_first_certificate_message_starts_a_new_connection():
    starts = {
        (role, direction): trace_update(role, direction, "CERTIFICATE_EXCHANGE").restart
        for role in (ROLE_A, ROLE_B)
        for direction in ("sent", "received")
    }

    assert starts == {
        (ROLE_A, "sent"): True,
        (ROLE_A, "received"): False,
        (ROLE_B, "received"): True,
        (ROLE_B, "sent"): False,
    }
    assert not trace_update(ROLE_A, "sent", "MASTER_KEY_1").restart


@pytest.mark.parametrize(
    "message_type, text",
    [
        ("MASTER_KEY_4", "Master Key: Message 4 sent (A → B)"),
        ("SESSION_KEY_REQUEST", "Session Key: Message 1 sent (A → B)"),
        ("SESSION_KEY_CONFIRMATION", "Session Key: Message 3 sent (A → B)"),
    ],
)
def test_protocol_messages_keep_their_numbers(message_type, text):
    assert trace_update(ROLE_A, "sent", message_type).text == text


def test_unknown_messages_are_ignored_and_unknown_progress_is_only_a_log_line():
    assert trace_update(ROLE_A, "sent", "PING") is None
    update = progress_update("something else")
    assert (update.text, update.stage, update.status) == ("something else", None, None)


def test_a_side_that_only_sent_is_never_shown_as_accepted():
    assert "accepted" not in progress_update("Master key sent").detail.lower()
    assert "accepted" not in progress_update("Session key confirmation sent").detail.lower()
    assert progress_update("Session key accepted").status is StageStatus.COMPLETED


def test_every_progress_sentence_of_the_window_exists_in_the_backend():
    """If the backend changes a sentence, the window would silently stop showing it."""
    files = [
        ROOT / "core" / "protocols" / "master_key_exchange.py",
        ROOT / "core" / "protocols" / "session_key_exchange.py",
        ROOT / "apps" / "client_common" / "service.py",  # the secure session sentences
    ]
    source = "".join(path.read_text(encoding="utf-8") for path in files)

    for sentence in events._PROGRESS:
        assert f'"{sentence}"' in source, sentence


@pytest.mark.parametrize(
    "text, expected",
    [
        ("AB" * 32, "ab" * 32),
        (":".join(["AB"] * 32), "ab" * 32),
        (" ".join(["abcd"] * 16), "abcd" * 16),
        ("ab" * 31, None),
        ("zz" * 32, None),
        ("", None),
    ],
)
def test_fingerprints_are_normalized(text, expected):
    assert normalize_fingerprint(text) == expected
