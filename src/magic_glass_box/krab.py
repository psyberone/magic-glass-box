from __future__ import annotations

import contextlib
import http.client
import json
import math
import re
import socket
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from . import __version__
from .domain import validate_krab_id, validate_project_key

DEFAULT_KRAB_PORT = 8765
MAX_RESPONSE_BYTES = 1024 * 1024
MAX_REQUEST_BYTES = 32 * 1024
MAX_LABEL_BYTES = 256
MAX_TITLE_BYTES = 512
MAX_BODY_BYTES = 16 * 1024
MAX_NOTE_BYTES = 4 * 1024
MAX_HISTORY_EVENTS = 128
KRAB_HANDLE_RE = re.compile(r"^[a-z][a-z0-9_-]{2,31}$")
IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{7,127}$")
EXTERNAL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,255}$")
ITEM_STATUS = {
    "open.pending",
    "open.in_progress",
    "open.under_review",
    "open.needs_changes",
    "open.approved",
    "closed.approved",
    "closed.rejected",
    "closed.handled",
}
COMPLETION_POLICIES = {"workflow", "receipt"}
EVENT_KINDS = {"item.created", "status.changed", "item.reminded"}
WORK_CLAIM_KINDS = {"issue", "pull_request"}
WORK_CLAIM_STATUSES = {
    "available",
    "claimed",
    "active",
    "held",
    "under_review",
    "done",
}
WORK_CLAIM_PATHS = {"issue": "issues", "pull_request": "pull-requests"}


def _remaining_http_time(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Krab request deadline expired")
    return remaining


def _apply_http_deadline(connection: Any, deadline: float) -> None:
    remaining = _remaining_http_time(deadline)
    if hasattr(connection, "timeout"):
        connection.timeout = remaining
    active_socket = getattr(connection, "sock", None)
    if active_socket is not None:
        active_socket.settimeout(remaining)


def _expire_http_connection(connection: Any) -> None:
    active_socket = getattr(connection, "sock", None)
    if active_socket is not None:
        with contextlib.suppress(OSError):
            active_socket.shutdown(socket.SHUT_RDWR)
    with contextlib.suppress(OSError):
        connection.close()


def _read_bounded_http_body(
    response: Any,
    connection: Any,
    *,
    deadline: float,
    maximum: int,
) -> bytes:
    read_once = getattr(response, "read1", None)
    if not callable(read_once):
        _apply_http_deadline(connection, deadline)
        raw = response.read(maximum + 1)
        _apply_http_deadline(connection, deadline)
        return raw
    chunks: list[bytes] = []
    size = 0
    while size <= maximum:
        _apply_http_deadline(connection, deadline)
        chunk = read_once(min(64 * 1024, maximum + 1 - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    _apply_http_deadline(connection, deadline)
    return b"".join(chunks)


class KrabError(RuntimeError):
    """The Krab API was unavailable or returned an invalid response."""


class KrabHTTPError(KrabError):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(f"Krab HTTP {status} ({code}): {message}")
        self.status = status
        self.code = code
        self.message = message


@dataclass(frozen=True)
class KrabIdentity:
    user_id: str
    handle: str
    token_version: int


@dataclass(frozen=True)
class KrabProject:
    project_id: str
    project_key: str
    role: str
    label: str
    content_risk_flags: tuple[str, ...]


@dataclass(frozen=True)
class KrabUserRef:
    user_id: str
    handle: str


@dataclass(frozen=True)
class KrabSession:
    session_id: str
    project_key: str
    state: str
    created_by_id: str
    created_at: str
    closed_at: str | None
    untrusted_label: str
    content_risk_flags: tuple[str, ...]
    participants: tuple[KrabUserRef, ...]
    project_id: str | None


@dataclass(frozen=True)
class SessionCloseReceipt:
    session_id: str
    project_key: str
    state: str
    closed_at: str


@dataclass(frozen=True)
class WorkClaimRef:
    claim_id: str
    kind: str
    external_id: str


@dataclass(frozen=True)
class WorkClaim:
    claim_id: str
    project_key: str
    kind: str
    external_id: str
    status: str
    version: int
    review_round: int
    assignee: KrabUserRef | None
    created_by: KrabUserRef
    created_at: str
    updated_at: str


@dataclass(frozen=True)
class WorkClaimPage:
    project_key: str
    kind: str
    claims: tuple[WorkClaim, ...]


@dataclass(frozen=True)
class ActivityEvent:
    event_seq: int
    kind: str
    project_key: str
    session_id: str
    item_id: str
    actor: KrabUserRef
    creator: KrabUserRef
    recipient: KrabUserRef
    work_claim: WorkClaimRef | None
    from_status: str | None
    to_status: str | None
    current_status: str
    version: int
    created_at: str
    untrusted_title: str
    completion_policy: str = "workflow"


@dataclass(frozen=True)
class ActivityPage:
    project_key: str
    after: int
    next_cursor: int
    events: tuple[ActivityEvent, ...]


@dataclass(frozen=True)
class InboxEvent:
    event_seq: int
    kind: str
    project_key: str
    session_id: str
    item_id: str
    actor: KrabUserRef
    creator: KrabUserRef
    recipient: KrabUserRef
    work_claim: WorkClaimRef | None
    from_status: str | None
    to_status: str | None
    current_status: str
    version: int
    created_at: str
    untrusted_title: str
    untrusted_body: str | None
    untrusted_note: str | None
    content_risk_flags: tuple[str, ...]
    completion_policy: str = "workflow"
    in_reply_to_item_id: str | None = None
    reply_binding_present: bool = field(default=False, compare=False, repr=False)


@dataclass(frozen=True)
class InboxCapacityWarning:
    session_id: str
    creator: KrabUserRef
    open_items: int
    limit: int
    remaining_capacity: int


@dataclass(frozen=True)
class InboxPage:
    project_key: str
    after: int
    next_cursor: int
    acked_through: int
    unread: bool
    events: tuple[InboxEvent, ...]
    capacity_warnings: tuple[InboxCapacityWarning, ...] = ()
    capacity_warnings_truncated: bool = False


@dataclass(frozen=True)
class InboxAck:
    project_key: str
    acked_through: int
    updated_at: str


@dataclass(frozen=True)
class SessionItemHistoryEvent:
    event_seq: int
    kind: str
    actor: KrabUserRef
    from_status: str | None
    to_status: str | None
    created_at: str
    untrusted_note: str | None
    content_risk_flags: tuple[str, ...]


@dataclass(frozen=True)
class SessionItem:
    item_id: str
    project_key: str
    session_id: str
    creator: KrabUserRef
    recipient: KrabUserRef
    work_claim: WorkClaimRef | None
    status: str
    version: int
    created_at: str
    updated_at: str
    event_seq: int | None
    untrusted_title: str
    untrusted_body: str
    content_risk_flags: tuple[str, ...]
    history: tuple[SessionItemHistoryEvent, ...]
    completion_policy: str = "workflow"
    in_reply_to_item_id: str | None = None
    reply_binding_present: bool = field(default=False, compare=False, repr=False)


@dataclass(frozen=True)
class WorkClaimReviewResult:
    action: str
    review_round: int
    notification_item_id: str
    notification_event_seq: int
    claim: WorkClaim
    notification: SessionItem


@dataclass(frozen=True)
class SessionItemReminder:
    event_seq: int
    project_key: str
    session_id: str
    item_id: str
    recipient_id: str


ConnectionFactory = Callable[[str, int, float], http.client.HTTPConnection]


def validate_base_url(value: str) -> tuple[str, int, str]:
    parsed = urlsplit(value)
    if (
        parsed.scheme != "http"
        or parsed.hostname not in {"127.0.0.1", "localhost"}
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise KrabError(
            "Krab URL must be an HTTP loopback origin without credentials or a path"
        )
    try:
        port = parsed.port or DEFAULT_KRAB_PORT
    except ValueError as exc:
        raise KrabError("Krab URL contains an invalid port") from exc
    return parsed.hostname, port, f"http://{parsed.hostname}:{port}"


def _strict_json(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise KrabError("Krab returned non-UTF-8 JSON") from exc

    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise KrabError("Krab returned a duplicate JSON key")
            result[key] = value
        return result

    def reject_constant(value: str) -> None:
        raise KrabError(f"Krab returned an invalid JSON number: {value}")

    try:
        value = json.loads(
            text,
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
    except KrabError:
        raise
    except (json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise KrabError("Krab returned malformed JSON") from exc
    if not isinstance(value, dict):
        raise KrabError("Krab response must be a JSON object")
    return value


def _exact_object(value: object, *, fields: set[str], label: str) -> Mapping[str, Any]:
    if not isinstance(value, dict) or set(value) != fields:
        raise KrabError(f"invalid {label} object")
    return value


def _integer(value: object, *, minimum: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise KrabError(f"invalid {label}")
    return value


def _text(value: object, *, label: str, max_bytes: int = 16_384) -> str:
    if (
        not isinstance(value, str)
        or "\x00" in value
        or len(value.encode("utf-8")) > max_bytes
    ):
        raise KrabError(f"invalid {label}")
    return value


def _timestamp(value: object, *, label: str) -> str:
    text = _text(value, label=label, max_bytes=64)
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise KrabError(f"invalid {label}") from exc
    if parsed.tzinfo is None:
        raise KrabError(f"invalid {label}")
    return text


def _handle(value: object) -> str:
    if not isinstance(value, str) or KRAB_HANDLE_RE.fullmatch(value) is None:
        raise KrabError("invalid Krab handle")
    return value


def _idempotency_key(value: object) -> str:
    if not isinstance(value, str) or IDEMPOTENCY_KEY_RE.fullmatch(value) is None:
        raise KrabError("invalid idempotency key")
    return value


def _external_id(value: object) -> str:
    if not isinstance(value, str) or EXTERNAL_ID_RE.fullmatch(value) is None:
        raise KrabError("invalid work-claim external ID")
    return value


def _user_ref(value: object, label: str) -> KrabUserRef:
    item = _exact_object(value, fields={"user_id", "handle"}, label=label)
    try:
        user_id = validate_krab_id(item["user_id"], "usr")
    except ValueError as exc:
        raise KrabError(f"invalid {label} user ID") from exc
    return KrabUserRef(user_id=user_id, handle=_handle(item["handle"]))


def _risk_flags(value: object, *, label: str) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or len(value) > 64
        or any(
            not isinstance(flag, str)
            or not flag
            or "\x00" in flag
            or len(flag.encode("utf-8")) > 64
            for flag in value
        )
        or len(set(value)) != len(value)
    ):
        raise KrabError(f"invalid {label} risk flags")
    return tuple(value)


def _work_claim(value: object) -> WorkClaimRef | None:
    if value is None:
        return None
    item = _exact_object(
        value,
        fields={"claim_id", "kind", "external_id"},
        label="work claim",
    )
    try:
        claim_id = validate_krab_id(item["claim_id"], "clm")
    except ValueError as exc:
        raise KrabError("invalid work-claim ID") from exc
    kind = item["kind"]
    if not isinstance(kind, str) or kind not in {"issue", "pull_request"}:
        raise KrabError("invalid work-claim kind")
    return WorkClaimRef(
        claim_id=claim_id,
        kind=kind,
        external_id=_external_id(item["external_id"]),
    )


def _item_status(value: object, *, nullable: bool = False) -> str | None:
    if value is None and nullable:
        return None
    if not isinstance(value, str) or value not in ITEM_STATUS:
        raise KrabError("invalid session-item status")
    return value


def _session(
    value: object,
    *,
    project_key: str,
    created: bool,
) -> KrabSession:
    response = _exact_object(
        value,
        fields={"trusted_metadata", "untrusted_text", "content_risk_flags"},
        label="session",
    )
    metadata_fields = {
        "session_id",
        "project_key",
        "state",
        "created_by",
        "created_at",
    }
    metadata_fields.update({"project_id", "participants"} if created else {"closed_at"})
    metadata = _exact_object(
        response["trusted_metadata"],
        fields=metadata_fields,
        label="session metadata",
    )
    text = _exact_object(
        response["untrusted_text"], fields={"label"}, label="session text"
    )
    if metadata["project_key"] != project_key:
        raise KrabError("session belongs to another project")
    try:
        session_id = validate_krab_id(metadata["session_id"], "ses")
        creator_id = validate_krab_id(metadata["created_by"], "usr")
    except ValueError as exc:
        raise KrabError("invalid session object ID") from exc
    state = metadata["state"]
    if state not in {"active", "closed"}:
        raise KrabError("invalid session state")
    closed_value = None if created else metadata["closed_at"]
    if state == "closed":
        if created or closed_value is None:
            raise KrabError("invalid closed session timestamp")
        closed_at = _timestamp(closed_value, label="session close timestamp")
    else:
        if closed_value is not None:
            raise KrabError("invalid active session timestamp")
        closed_at = None

    project_id: str | None = None
    participants: tuple[KrabUserRef, ...] = ()
    if created:
        try:
            project_id = validate_krab_id(metadata["project_id"], "prj")
        except ValueError as exc:
            raise KrabError("invalid session project ID") from exc
        participant_values = metadata["participants"]
        if (
            not isinstance(participant_values, list)
            or not 1 <= len(participant_values) <= 32
        ):
            raise KrabError("invalid session participants")
        participants = tuple(
            _user_ref(entry, "session participant") for entry in participant_values
        )
        if (
            len({entry.user_id for entry in participants}) != len(participants)
            or len({entry.handle for entry in participants}) != len(participants)
            or tuple(sorted(participants, key=lambda entry: entry.handle))
            != participants
            or creator_id not in {entry.user_id for entry in participants}
        ):
            raise KrabError("invalid session participants")

    return KrabSession(
        session_id=session_id,
        project_key=project_key,
        state=state,
        created_by_id=creator_id,
        created_at=_timestamp(
            metadata["created_at"], label="session creation timestamp"
        ),
        closed_at=closed_at,
        untrusted_label=_text(
            text["label"], label="session label", max_bytes=MAX_LABEL_BYTES
        ),
        content_risk_flags=_risk_flags(response["content_risk_flags"], label="session"),
        participants=participants,
        project_id=project_id,
    )


def _inbox_event(value: object, *, project_key: str) -> InboxEvent:
    event = _exact_object(
        value,
        fields={"trusted_metadata", "untrusted_text", "content_risk_flags"},
        label="inbox event",
    )
    metadata_fields = {
        "event_seq",
        "kind",
        "project_key",
        "session_id",
        "item_id",
        "actor",
        "creator",
        "recipient",
        "work_claim",
        "from_status",
        "to_status",
        "current_status",
        "version",
        "created_at",
    }
    raw_metadata = event["trusted_metadata"]
    if isinstance(raw_metadata, dict) and "completion_policy" in raw_metadata:
        metadata_fields.add("completion_policy")
    if isinstance(raw_metadata, dict) and "in_reply_to_item_id" in raw_metadata:
        metadata_fields.add("in_reply_to_item_id")
    metadata = _exact_object(
        raw_metadata,
        fields=metadata_fields,
        label="inbox event metadata",
    )
    if metadata["project_key"] != project_key:
        raise KrabError("inbox event belongs to another project")
    kind = metadata["kind"]
    if not isinstance(kind, str) or kind not in EVENT_KINDS:
        raise KrabError("invalid inbox event kind")
    expected_text = {"title", "body"} if kind == "item.created" else {"title"}
    raw_text = event["untrusted_text"]
    if kind == "status.changed" and isinstance(raw_text, dict) and "note" in raw_text:
        expected_text.add("note")
    text = _exact_object(raw_text, fields=expected_text, label="inbox event text")
    try:
        session_id = validate_krab_id(metadata["session_id"], "ses")
        item_id = validate_krab_id(metadata["item_id"], "itm")
    except ValueError as exc:
        raise KrabError("invalid inbox event object ID") from exc
    reply_binding_present = "in_reply_to_item_id" in metadata
    in_reply_to_item_id = _reply_binding(metadata, label="inbox event")
    from_status = _item_status(metadata["from_status"], nullable=True)
    to_status = _item_status(metadata["to_status"], nullable=True)
    current_status = _item_status(metadata["current_status"]) or ""
    completion_policy = _completion_policy(
        metadata.get("completion_policy", "workflow"),
        statuses=(from_status, to_status, current_status),
        label="inbox event",
    )
    body = (
        _text(text["body"], label="inbox event body", max_bytes=MAX_BODY_BYTES)
        if "body" in text
        else None
    )
    note = (
        _text(text["note"], label="inbox event note", max_bytes=MAX_NOTE_BYTES)
        if "note" in text
        else None
    )
    if note == "":
        raise KrabError("invalid inbox event note")
    return InboxEvent(
        event_seq=_integer(
            metadata["event_seq"], minimum=1, label="inbox event sequence"
        ),
        kind=kind,
        project_key=project_key,
        session_id=session_id,
        item_id=item_id,
        actor=_user_ref(metadata["actor"], "inbox event actor"),
        creator=_user_ref(metadata["creator"], "inbox event creator"),
        recipient=_user_ref(metadata["recipient"], "inbox event recipient"),
        work_claim=_work_claim(metadata["work_claim"]),
        from_status=from_status,
        to_status=to_status,
        current_status=current_status,
        version=_integer(metadata["version"], minimum=1, label="item version"),
        created_at=_timestamp(metadata["created_at"], label="inbox event timestamp"),
        untrusted_title=_text(
            text["title"], label="inbox event title", max_bytes=MAX_TITLE_BYTES
        ),
        untrusted_body=body,
        untrusted_note=note,
        content_risk_flags=_risk_flags(
            event["content_risk_flags"], label="inbox event"
        ),
        completion_policy=completion_policy,
        in_reply_to_item_id=in_reply_to_item_id,
        reply_binding_present=reply_binding_present,
    )


def _inbox_capacity_warning(value: object) -> InboxCapacityWarning:
    warning = _exact_object(
        value,
        fields={
            "session_id",
            "creator",
            "open_items",
            "limit",
            "remaining_capacity",
        },
        label="inbox capacity warning",
    )
    try:
        session_id = validate_krab_id(warning["session_id"], "ses")
    except ValueError as exc:
        raise KrabError("invalid inbox capacity warning session") from exc
    open_items = _integer(
        warning["open_items"], minimum=80, label="inbox capacity warning count"
    )
    limit = _integer(warning["limit"], minimum=1, label="inbox capacity warning limit")
    remaining = _integer(
        warning["remaining_capacity"],
        minimum=0,
        label="inbox capacity warning remainder",
    )
    if limit != 100 or open_items > limit or remaining != limit - open_items:
        raise KrabError("invalid inbox capacity warning bounds")
    return InboxCapacityWarning(
        session_id=session_id,
        creator=_user_ref(warning["creator"], "inbox capacity warning creator"),
        open_items=open_items,
        limit=limit,
        remaining_capacity=remaining,
    )


def _completion_policy(
    value: object,
    *,
    statuses: tuple[str | None, ...],
    label: str,
) -> str:
    if not isinstance(value, str) or value not in COMPLETION_POLICIES:
        raise KrabError(f"invalid {label} completion policy")
    if value == "workflow":
        valid = all(status != "closed.handled" for status in statuses)
    else:
        valid = all(
            status in {None, "open.pending", "closed.handled"} for status in statuses
        )
    if not valid:
        raise KrabError(f"invalid {label} completion policy for status")
    return value


def _reply_binding(metadata: Mapping[str, Any], *, label: str) -> str | None:
    value = metadata.get("in_reply_to_item_id")
    if value is None:
        return None
    try:
        return validate_krab_id(value, "itm")
    except ValueError as exc:
        raise KrabError(f"invalid {label} reply binding") from exc


def _session_item_history(value: object) -> SessionItemHistoryEvent:
    event = _exact_object(
        value,
        fields={"trusted_metadata", "untrusted_text", "content_risk_flags"},
        label="session-item history event",
    )
    metadata = _exact_object(
        event["trusted_metadata"],
        fields={
            "event_seq",
            "kind",
            "actor",
            "from_status",
            "to_status",
            "created_at",
        },
        label="session-item history metadata",
    )
    text = _exact_object(
        event["untrusted_text"],
        fields={"note"},
        label="session-item history text",
    )
    kind = metadata["kind"]
    if not isinstance(kind, str) or kind not in EVENT_KINDS:
        raise KrabError("invalid session-item history event kind")
    note_value = text["note"]
    note = (
        None
        if note_value is None
        else _text(
            note_value, label="session-item history note", max_bytes=MAX_NOTE_BYTES
        )
    )
    return SessionItemHistoryEvent(
        event_seq=_integer(
            metadata["event_seq"], minimum=1, label="history event sequence"
        ),
        kind=kind,
        actor=_user_ref(metadata["actor"], "history actor"),
        from_status=_item_status(metadata["from_status"], nullable=True),
        to_status=_item_status(metadata["to_status"], nullable=True),
        created_at=_timestamp(metadata["created_at"], label="history timestamp"),
        untrusted_note=note,
        content_risk_flags=_risk_flags(event["content_risk_flags"], label="history"),
    )


def _session_item(
    value: object,
    *,
    project_key: str,
    session_id: str,
    item_id: str | None,
    created: bool,
) -> SessionItem:
    response_fields = {"trusted_metadata", "untrusted_text", "content_risk_flags"}
    if not created:
        response_fields.add("history")
    response = _exact_object(
        value, fields=response_fields, label="session-item response"
    )
    metadata_fields = {
        "item_id",
        "project_key",
        "session_id",
        "creator",
        "recipient",
        "work_claim",
        "status",
        "version",
        "created_at",
        "updated_at",
    }
    if created:
        metadata_fields.add("event_seq")
    raw_metadata = response["trusted_metadata"]
    if isinstance(raw_metadata, dict) and "completion_policy" in raw_metadata:
        metadata_fields.add("completion_policy")
    if isinstance(raw_metadata, dict) and "in_reply_to_item_id" in raw_metadata:
        metadata_fields.add("in_reply_to_item_id")
    metadata = _exact_object(
        raw_metadata,
        fields=metadata_fields,
        label="session-item metadata",
    )
    text = _exact_object(
        response["untrusted_text"],
        fields={"title", "body"},
        label="session-item text",
    )
    if metadata["project_key"] != project_key:
        raise KrabError("session-item project does not match the request")
    try:
        response_session_id = validate_krab_id(metadata["session_id"], "ses")
        response_item_id = validate_krab_id(metadata["item_id"], "itm")
    except ValueError as exc:
        raise KrabError("invalid session-item object ID") from exc
    if response_session_id != session_id:
        raise KrabError("session-item session does not match the request")
    if item_id is not None and response_item_id != item_id:
        raise KrabError("session-item item does not match the request")
    reply_binding_present = "in_reply_to_item_id" in metadata
    in_reply_to_item_id = _reply_binding(metadata, label="session-item")

    history: tuple[SessionItemHistoryEvent, ...] = ()
    if not created:
        history_values = response["history"]
        if (
            not isinstance(history_values, list)
            or not history_values
            or len(history_values) > MAX_HISTORY_EVENTS
        ):
            raise KrabError("invalid session-item history")
        history = tuple(_session_item_history(event) for event in history_values)
        if any(
            current.event_seq <= previous.event_seq
            for previous, current in zip(history, history[1:], strict=False)
        ):
            raise KrabError("session-item history is not strictly ordered")

    status = _item_status(metadata["status"]) or ""
    completion_policy = _completion_policy(
        metadata.get("completion_policy", "workflow"),
        statuses=(
            status,
            *(
                event_status
                for event in history
                for event_status in (event.from_status, event.to_status)
            ),
        ),
        label="session-item",
    )

    return SessionItem(
        item_id=response_item_id,
        project_key=project_key,
        session_id=response_session_id,
        creator=_user_ref(metadata["creator"], "session-item creator"),
        recipient=_user_ref(metadata["recipient"], "session-item recipient"),
        work_claim=_work_claim(metadata["work_claim"]),
        status=status,
        version=_integer(metadata["version"], minimum=1, label="session-item version"),
        created_at=_timestamp(metadata["created_at"], label="item creation timestamp"),
        updated_at=_timestamp(metadata["updated_at"], label="item update timestamp"),
        event_seq=(
            _integer(metadata["event_seq"], minimum=1, label="item event sequence")
            if created
            else None
        ),
        untrusted_title=_text(
            text["title"], label="session-item title", max_bytes=MAX_TITLE_BYTES
        ),
        untrusted_body=_text(
            text["body"], label="session-item body", max_bytes=MAX_BODY_BYTES
        ),
        content_risk_flags=_risk_flags(
            response["content_risk_flags"], label="session-item"
        ),
        history=history,
        completion_policy=completion_policy,
        in_reply_to_item_id=in_reply_to_item_id,
        reply_binding_present=reply_binding_present,
    )


class KrabClient:
    def __init__(
        self,
        base_url: str,
        token: str,
        *,
        timeout: float = 40.0,
        connection_factory: ConnectionFactory | None = None,
    ):
        self.host, self.port, self.base_url = validate_base_url(base_url)
        if not isinstance(token, str) or not token or len(token) > 256:
            raise KrabError("invalid Krab bearer token")
        if (
            isinstance(timeout, bool)
            or not isinstance(timeout, (int, float))
            or not math.isfinite(timeout)
            or not 0.05 <= timeout <= 60.0
        ):
            raise KrabError("Krab request timeout must be between 0.05 and 60 seconds")
        self._token = token
        self.timeout = float(timeout)
        self._connection_factory = connection_factory or self._new_connection

    @staticmethod
    def _new_connection(
        host: str, port: int, timeout: float
    ) -> http.client.HTTPConnection:
        return http.client.HTTPConnection(host, port, timeout=timeout)

    def _request(
        self,
        path: str,
        query: Mapping[str, str | int] | None = None,
        *,
        method: str = "GET",
        payload: Mapping[str, Any] | None = None,
        idempotency_key: str | None = None,
        expected_status: int = 200,
    ) -> dict[str, Any]:
        target = path
        if query:
            target += "?" + urlencode(query)
        headers = {
            "Accept": "application/json",
            "Authorization": f"Bearer {self._token}",
            "User-Agent": f"magic-glass-box/{__version__}",
        }
        body: bytes | None = None
        if payload is not None:
            try:
                body = json.dumps(
                    payload,
                    ensure_ascii=False,
                    allow_nan=False,
                    separators=(",", ":"),
                    sort_keys=True,
                ).encode("utf-8")
            except (TypeError, ValueError, RecursionError) as exc:
                raise KrabError("invalid Krab request body") from exc
            if not body or len(body) > MAX_REQUEST_BYTES:
                raise KrabError("Krab request exceeds the size limit")
            headers.update(
                {
                    "Content-Type": "application/json",
                    "Content-Length": str(len(body)),
                }
            )
        if idempotency_key is not None:
            headers["Idempotency-Key"] = idempotency_key
        deadline = time.monotonic() + self.timeout
        connection = self._connection_factory(self.host, self.port, self.timeout)
        watchdog = threading.Timer(
            max(0.0, deadline - time.monotonic()),
            _expire_http_connection,
            (connection,),
        )
        watchdog.daemon = True
        watchdog.start()
        try:
            _apply_http_deadline(connection, deadline)
            connection.request(method, target, body=body, headers=headers)
            _apply_http_deadline(connection, deadline)
            response = connection.getresponse()
            _apply_http_deadline(connection, deadline)
            declared = response.getheader("Content-Length")
            if declared is not None:
                try:
                    declared_size = int(declared)
                except ValueError as exc:
                    raise KrabError("Krab returned invalid Content-Length") from exc
                if declared_size < 0 or declared_size > MAX_RESPONSE_BYTES:
                    raise KrabError("Krab response exceeds the size limit")
            raw = _read_bounded_http_body(
                response,
                connection,
                deadline=deadline,
                maximum=MAX_RESPONSE_BYTES,
            )
            if len(raw) > MAX_RESPONSE_BYTES:
                raise KrabError("Krab response exceeds the size limit")
            status = response.status
        except KrabError:
            raise
        except (OSError, TimeoutError, http.client.HTTPException) as exc:
            retry = (
                "; mutation outcome may be unknown; retry with Idempotency-Key "
                + idempotency_key
                if idempotency_key is not None
                else ""
            )
            raise KrabError(f"Krab is unavailable: {exc}{retry}") from None
        finally:
            watchdog.cancel()
            connection.close()
        payload = _strict_json(raw)
        if status >= 400:
            error = payload.get("error")
            if isinstance(error, dict):
                code = error.get("code", "http_error")
                message = error.get("message", f"HTTP {status}")
            else:
                code, message = "http_error", f"HTTP {status}"
            raise KrabHTTPError(status, str(code), str(message))
        if status != expected_status:
            raise KrabError(f"Krab returned unexpected HTTP status {status}")
        return payload

    def whoami(self) -> KrabIdentity:
        payload = _exact_object(
            self._request("/v1/whoami"),
            fields={"trusted_metadata"},
            label="whoami response",
        )
        metadata = _exact_object(
            payload["trusted_metadata"],
            fields={"user_id", "handle", "token_version"},
            label="whoami metadata",
        )
        try:
            user_id = validate_krab_id(metadata["user_id"], "usr")
        except ValueError as exc:
            raise KrabError("invalid whoami user ID") from exc
        return KrabIdentity(
            user_id=user_id,
            handle=_handle(metadata["handle"]),
            token_version=_integer(
                metadata["token_version"], minimum=1, label="token version"
            ),
        )

    def projects(self) -> tuple[KrabProject, ...]:
        payload = _exact_object(
            self._request("/v1/projects"),
            fields={"projects"},
            label="project-list response",
        )
        entries = payload["projects"]
        if not isinstance(entries, list) or len(entries) > 10_000:
            raise KrabError("invalid project list")
        projects: list[KrabProject] = []
        for entry in entries:
            item = _exact_object(
                entry,
                fields={"trusted_metadata", "untrusted_text", "content_risk_flags"},
                label="project",
            )
            metadata = _exact_object(
                item["trusted_metadata"],
                fields={"project_id", "project_key", "role"},
                label="project metadata",
            )
            untrusted = _exact_object(
                item["untrusted_text"], fields={"label"}, label="project text"
            )
            flags = _risk_flags(item["content_risk_flags"], label="project")
            try:
                project_id = validate_krab_id(metadata["project_id"], "prj")
                project_key = validate_project_key(metadata["project_key"])
            except ValueError as exc:
                raise KrabError("invalid project identifier") from exc
            role = metadata["role"]
            if not isinstance(role, str) or role not in {
                "member",
                "coordinator",
                "admin",
            }:
                raise KrabError("invalid project role")
            projects.append(
                KrabProject(
                    project_id=project_id,
                    project_key=project_key,
                    role=role,
                    label=_text(
                        untrusted["label"], label="project label", max_bytes=256
                    ),
                    content_risk_flags=flags,
                )
            )
        return tuple(projects)

    def sessions(self, project_key: str) -> tuple[KrabSession, ...]:
        try:
            key = validate_project_key(project_key)
        except ValueError as exc:
            raise KrabError(str(exc)) from exc
        payload = _exact_object(
            self._request("/v1/projects/" + quote(key, safe="") + "/sessions"),
            fields={"sessions"},
            label="session-list response",
        )
        entries = payload["sessions"]
        if not isinstance(entries, list) or len(entries) > 10_000:
            raise KrabError("invalid session list")
        sessions = tuple(
            _session(entry, project_key=key, created=False) for entry in entries
        )
        if len({session.session_id for session in sessions}) != len(sessions):
            raise KrabError("session response contains duplicate sessions")
        return sessions

    def create_session(
        self,
        project_key: str,
        *,
        label: str,
        participant_handles: tuple[str, ...],
        idempotency_key: str,
    ) -> KrabSession:
        try:
            key = validate_project_key(project_key)
        except ValueError as exc:
            raise KrabError(str(exc)) from exc
        request_label = _text(label, label="session label", max_bytes=MAX_LABEL_BYTES)
        if (
            not isinstance(participant_handles, tuple)
            or not 1 <= len(participant_handles) <= 32
        ):
            raise KrabError("session participants must contain 1 to 32 handles")
        handles = tuple(sorted({_handle(value) for value in participant_handles}))
        response = self._request(
            "/v1/projects/" + quote(key, safe="") + "/sessions",
            method="POST",
            payload={"label": request_label, "participants": list(handles)},
            idempotency_key=_idempotency_key(idempotency_key),
            expected_status=201,
        )
        return _session(response, project_key=key, created=True)

    def close_session(
        self,
        project_key: str,
        session_id: str,
        *,
        idempotency_key: str,
    ) -> SessionCloseReceipt:
        try:
            key = validate_project_key(project_key)
            session = validate_krab_id(session_id, "ses")
        except ValueError as exc:
            raise KrabError(str(exc)) from exc
        response = _exact_object(
            self._request(
                "/v1/projects/"
                + quote(key, safe="")
                + "/sessions/"
                + quote(session, safe="")
                + "/close",
                method="POST",
                payload={},
                idempotency_key=_idempotency_key(idempotency_key),
            ),
            fields={"trusted_metadata"},
            label="session-close response",
        )
        metadata = _exact_object(
            response["trusted_metadata"],
            fields={"session_id", "project_key", "state", "closed_at"},
            label="session-close metadata",
        )
        if metadata["session_id"] != session:
            raise KrabError("session-close response session does not match the request")
        if metadata["project_key"] != key:
            raise KrabError("session-close response project does not match the request")
        if metadata["state"] != "closed":
            raise KrabError("invalid session-close state")
        return SessionCloseReceipt(
            session_id=session,
            project_key=key,
            state="closed",
            closed_at=_timestamp(
                metadata["closed_at"], label="session close timestamp"
            ),
        )

    def inbox(
        self,
        project_key: str,
        *,
        after: int | None = 0,
        unread: bool = False,
        limit: int = 50,
        wait: int = 0,
    ) -> InboxPage:
        try:
            key = validate_project_key(project_key)
        except ValueError as exc:
            raise KrabError(str(exc)) from exc
        if not isinstance(unread, bool):
            raise KrabError("unread must be a boolean")
        if unread and after is not None:
            raise KrabError("after and unread cannot be used together")
        if after is not None and (
            isinstance(after, bool) or not isinstance(after, int) or after < 0
        ):
            raise KrabError("after must be a non-negative integer")
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= 100
        ):
            raise KrabError("limit must be between 1 and 100")
        if isinstance(wait, bool) or not isinstance(wait, int) or not 0 <= wait <= 30:
            raise KrabError("wait must be between 0 and 30")
        query: dict[str, str | int] = {"limit": limit, "wait": wait}
        if unread:
            query["unread"] = 1
        else:
            query["after"] = 0 if after is None else after
        payload = _exact_object(
            self._request("/v1/projects/" + quote(key, safe="") + "/inbox", query),
            fields={"trusted_metadata", "events"},
            label="inbox response",
        )
        metadata_fields = {
            "project_key",
            "after",
            "next_cursor",
            "acked_through",
            "unread",
        }
        raw_metadata = payload["trusted_metadata"]
        capacity_fields = {"capacity_warnings", "capacity_warnings_truncated"}
        present_capacity_fields = (
            capacity_fields.intersection(raw_metadata)
            if isinstance(raw_metadata, dict)
            else set()
        )
        if present_capacity_fields and present_capacity_fields != capacity_fields:
            raise KrabError("invalid inbox capacity warning metadata")
        metadata_fields.update(present_capacity_fields)
        metadata = _exact_object(
            raw_metadata,
            fields=metadata_fields,
            label="inbox metadata",
        )
        if metadata["project_key"] != key:
            raise KrabError("inbox response project does not match the request")
        response_after = _integer(metadata["after"], minimum=0, label="inbox after")
        if not unread and response_after != (0 if after is None else after):
            raise KrabError("inbox response cursor does not match the request")
        if metadata["unread"] is not unread:
            raise KrabError("inbox response mode does not match the request")
        next_cursor = _integer(
            metadata["next_cursor"], minimum=0, label="inbox next cursor"
        )
        acked_through = _integer(
            metadata["acked_through"], minimum=0, label="inbox acknowledgement"
        )
        entries = payload["events"]
        if not isinstance(entries, list) or len(entries) > limit:
            raise KrabError("invalid inbox event list")
        events = tuple(_inbox_event(entry, project_key=key) for entry in entries)
        if any(
            current.event_seq <= previous.event_seq
            for previous, current in zip(events, events[1:], strict=False)
        ):
            raise KrabError("inbox events are not strictly ordered")
        if events and events[0].event_seq <= response_after:
            raise KrabError("inbox event does not follow the response cursor")
        expected_cursor = events[-1].event_seq if events else response_after
        if next_cursor != expected_cursor:
            raise KrabError("inbox next cursor does not match its events")
        warnings: tuple[InboxCapacityWarning, ...] = ()
        warnings_truncated = False
        if present_capacity_fields:
            warning_values = metadata["capacity_warnings"]
            if not isinstance(warning_values, list) or len(warning_values) > 100:
                raise KrabError("invalid inbox capacity warning list")
            warnings = tuple(_inbox_capacity_warning(value) for value in warning_values)
            if len(
                {(warning.session_id, warning.creator.user_id) for warning in warnings}
            ) != len(warnings):
                raise KrabError("inbox capacity warnings contain duplicate routes")
            raw_truncated = metadata["capacity_warnings_truncated"]
            if not isinstance(raw_truncated, bool):
                raise KrabError("invalid inbox capacity warning truncation")
            warnings_truncated = raw_truncated
        return InboxPage(
            project_key=key,
            after=response_after,
            next_cursor=next_cursor,
            acked_through=acked_through,
            unread=unread,
            events=events,
            capacity_warnings=warnings,
            capacity_warnings_truncated=warnings_truncated,
        )

    def ack_inbox(
        self,
        project_key: str,
        *,
        through: int,
        idempotency_key: str,
    ) -> InboxAck:
        try:
            key = validate_project_key(project_key)
        except ValueError as exc:
            raise KrabError(str(exc)) from exc
        if isinstance(through, bool) or not isinstance(through, int) or through < 0:
            raise KrabError("through must be a non-negative integer")
        response = _exact_object(
            self._request(
                "/v1/projects/" + quote(key, safe="") + "/inbox/ack",
                method="POST",
                payload={"through": through},
                idempotency_key=_idempotency_key(idempotency_key),
            ),
            fields={"trusted_metadata"},
            label="inbox-ack response",
        )
        metadata = _exact_object(
            response["trusted_metadata"],
            fields={"project_key", "acked_through", "updated_at"},
            label="inbox-ack metadata",
        )
        if metadata["project_key"] != key:
            raise KrabError("inbox-ack response project does not match the request")
        acked_through = _integer(
            metadata["acked_through"], minimum=0, label="inbox acknowledgement"
        )
        if acked_through != through:
            raise KrabError("inbox-ack response cursor does not match the request")
        return InboxAck(
            project_key=key,
            acked_through=acked_through,
            updated_at=_timestamp(
                metadata["updated_at"], label="inbox update timestamp"
            ),
        )

    def work_claims(
        self,
        project_key: str,
        *,
        kind: str,
        status: str | None = None,
        assignee: str | None = None,
        external_id: str | None = None,
    ) -> WorkClaimPage:
        try:
            key = validate_project_key(project_key)
        except ValueError as exc:
            raise KrabError(str(exc)) from exc
        if not isinstance(kind, str) or kind not in WORK_CLAIM_KINDS:
            raise KrabError("invalid work-claim kind")
        if status is not None and (
            not isinstance(status, str) or status not in WORK_CLAIM_STATUSES
        ):
            raise KrabError("invalid work-claim status")
        if assignee is not None:
            assignee = _handle(assignee)
        if external_id is not None:
            external_id = _external_id(external_id)
        query: dict[str, str] = {}
        if status is not None:
            query["status"] = status
        if assignee is not None:
            query["assignee"] = assignee
        if external_id is not None:
            query["external_id"] = external_id
        payload = _exact_object(
            self._request(
                "/v1/projects/" + quote(key, safe="") + "/" + WORK_CLAIM_PATHS[kind],
                query,
            ),
            fields={"trusted_metadata", "claims"},
            label="work-claim list response",
        )
        metadata = _exact_object(
            payload["trusted_metadata"],
            fields={"project_key", "kind", "count"},
            label="work-claim list metadata",
        )
        if metadata["project_key"] != key:
            raise KrabError("work-claim response project does not match the request")
        if metadata["kind"] != kind:
            raise KrabError("work-claim response kind does not match the request")
        entries = payload["claims"]
        if not isinstance(entries, list) or len(entries) > 10_000:
            raise KrabError("invalid work-claim list")
        count = _integer(metadata["count"], minimum=0, label="work-claim count")
        if count != len(entries):
            raise KrabError("work-claim count does not match the response")
        claims = tuple(self._work_claim(entry, key, kind) for entry in entries)
        if external_id is not None:
            if len(claims) > 1:
                raise KrabError(
                    "work-claim response has more than one exact external ID match"
                )
            if any(claim.external_id != external_id for claim in claims):
                raise KrabError("work-claim response does not match external ID filter")
        if len({claim.claim_id for claim in claims}) != len(claims):
            raise KrabError("work-claim response contains duplicate claims")
        return WorkClaimPage(project_key=key, kind=kind, claims=claims)

    def submit_work_claim(
        self,
        project_key: str,
        claim_id: str,
        *,
        kind: str,
        session_id: str,
        recipient_handle: str,
        expected_version: int,
        body: str,
        idempotency_key: str,
    ) -> WorkClaimReviewResult:
        key, claim, session = self._claim_review_scope(
            project_key,
            claim_id,
            kind=kind,
            session_id=session_id,
            expected_version=expected_version,
        )
        recipient = _handle(recipient_handle)
        request_body = _text(
            body, label="claim submission body", max_bytes=MAX_BODY_BYTES
        )
        if not request_body:
            raise KrabError("invalid claim submission body")
        response = self._request(
            "/v1/projects/"
            + quote(key, safe="")
            + "/"
            + WORK_CLAIM_PATHS[kind]
            + "/"
            + quote(claim, safe="")
            + "/submit",
            method="POST",
            payload={
                "to": recipient,
                "session_id": session,
                "expected_version": expected_version,
                "body": request_body,
            },
            idempotency_key=_idempotency_key(idempotency_key),
        )
        return self._work_claim_review_result(
            response,
            expected_action="submitted",
            project_key=key,
            kind=kind,
            claim_id=claim,
            session_id=session,
            expected_version=expected_version,
            body=request_body,
            recipient_handle=recipient,
        )

    def review_work_claim(
        self,
        project_key: str,
        claim_id: str,
        *,
        kind: str,
        session_id: str,
        action: str,
        expected_version: int,
        body: str,
        idempotency_key: str,
    ) -> WorkClaimReviewResult:
        key, claim, session = self._claim_review_scope(
            project_key,
            claim_id,
            kind=kind,
            session_id=session_id,
            expected_version=expected_version,
        )
        if not isinstance(action, str) or action not in {
            "changes_requested",
            "approved",
        }:
            raise KrabError("invalid claim review action")
        request_body = _text(body, label="claim review body", max_bytes=MAX_BODY_BYTES)
        if not request_body:
            raise KrabError("invalid claim review body")
        response = self._request(
            "/v1/projects/"
            + quote(key, safe="")
            + "/"
            + WORK_CLAIM_PATHS[kind]
            + "/"
            + quote(claim, safe="")
            + "/review",
            method="POST",
            payload={
                "action": action,
                "session_id": session,
                "expected_version": expected_version,
                "body": request_body,
            },
            idempotency_key=_idempotency_key(idempotency_key),
        )
        return self._work_claim_review_result(
            response,
            expected_action=action,
            project_key=key,
            kind=kind,
            claim_id=claim,
            session_id=session,
            expected_version=expected_version,
            body=request_body,
            recipient_handle=None,
        )

    @staticmethod
    def _claim_review_scope(
        project_key: str,
        claim_id: str,
        *,
        kind: str,
        session_id: str,
        expected_version: int,
    ) -> tuple[str, str, str]:
        try:
            key = validate_project_key(project_key)
            claim = validate_krab_id(claim_id, "clm")
            session = validate_krab_id(session_id, "ses")
        except ValueError as exc:
            raise KrabError(str(exc)) from exc
        if not isinstance(kind, str) or kind not in WORK_CLAIM_KINDS:
            raise KrabError("invalid work-claim kind")
        if (
            isinstance(expected_version, bool)
            or not isinstance(expected_version, int)
            or expected_version < 1
        ):
            raise KrabError("expected version must be a positive integer")
        return key, claim, session

    @staticmethod
    def _work_claim(value: object, project_key: str, kind: str) -> WorkClaim:
        item = _exact_object(
            value,
            fields={"trusted_metadata"},
            label="work claim",
        )
        metadata = _exact_object(
            item["trusted_metadata"],
            fields={
                "claim_id",
                "project_key",
                "kind",
                "external_id",
                "status",
                "version",
                "review_round",
                "assignee",
                "created_by",
                "created_at",
                "updated_at",
            },
            label="work-claim metadata",
        )
        if metadata["project_key"] != project_key:
            raise KrabError("work claim belongs to another project")
        if metadata["kind"] != kind:
            raise KrabError("work claim has an unexpected kind")
        try:
            claim_id = validate_krab_id(metadata["claim_id"], "clm")
        except ValueError as exc:
            raise KrabError("invalid work-claim claim ID") from exc
        claim_status = metadata["status"]
        if not isinstance(claim_status, str) or claim_status not in WORK_CLAIM_STATUSES:
            raise KrabError("invalid work-claim status")
        assignee_value = metadata["assignee"]
        assignee = (
            None
            if assignee_value is None
            else _user_ref(assignee_value, "work-claim assignee")
        )
        if (claim_status == "available") != (assignee is None):
            raise KrabError("invalid work-claim assignee for status")
        return WorkClaim(
            claim_id=claim_id,
            project_key=project_key,
            kind=kind,
            external_id=_external_id(metadata["external_id"]),
            status=claim_status,
            version=_integer(
                metadata["version"], minimum=1, label="work-claim version"
            ),
            review_round=_integer(
                metadata["review_round"],
                minimum=0,
                label="work-claim review round",
            ),
            assignee=assignee,
            created_by=_user_ref(metadata["created_by"], "work-claim creator"),
            created_at=_timestamp(
                metadata["created_at"], label="work-claim created timestamp"
            ),
            updated_at=_timestamp(
                metadata["updated_at"], label="work-claim updated timestamp"
            ),
        )

    @classmethod
    def _work_claim_review_result(
        cls,
        value: object,
        *,
        expected_action: str,
        project_key: str,
        kind: str,
        claim_id: str,
        session_id: str,
        expected_version: int,
        body: str,
        recipient_handle: str | None,
    ) -> WorkClaimReviewResult:
        response = _exact_object(
            value,
            fields={"trusted_metadata", "claim", "notification"},
            label="work-claim review response",
        )
        metadata = _exact_object(
            response["trusted_metadata"],
            fields={
                "action",
                "review_round",
                "notification_item_id",
                "notification_event_seq",
            },
            label="work-claim review metadata",
        )
        if metadata["action"] != expected_action:
            raise KrabError("work-claim review action does not match the request")
        review_round = _integer(
            metadata["review_round"], minimum=1, label="work-claim review round"
        )
        try:
            notification_item_id = validate_krab_id(
                metadata["notification_item_id"], "itm"
            )
        except ValueError as exc:
            raise KrabError("invalid work-claim review notification ID") from exc
        notification_event_seq = _integer(
            metadata["notification_event_seq"],
            minimum=1,
            label="work-claim review notification event sequence",
        )
        claim = cls._work_claim(response["claim"], project_key, kind)
        if claim.claim_id != claim_id:
            raise KrabError(
                "work-claim review response claim does not match the request"
            )
        expected_status = {
            "submitted": "under_review",
            "changes_requested": "active",
            "approved": "done",
        }[expected_action]
        if claim.status != expected_status:
            raise KrabError("work-claim review response status is inconsistent")
        if claim.version != expected_version + 1:
            raise KrabError("work-claim review response version is inconsistent")
        if claim.review_round != review_round:
            raise KrabError("work-claim review response round is inconsistent")
        notification = _session_item(
            response["notification"],
            project_key=project_key,
            session_id=session_id,
            item_id=notification_item_id,
            created=True,
        )
        if notification.event_seq != notification_event_seq:
            raise KrabError("work-claim review notification event is inconsistent")
        if notification.status != "open.pending" or notification.version != 1:
            raise KrabError("work-claim review notification state is inconsistent")
        if notification.completion_policy != "receipt":
            raise KrabError("work-claim review notification is not a receipt")
        if (
            not notification.reply_binding_present
            or notification.in_reply_to_item_id is not None
        ):
            raise KrabError("work-claim review notification reply binding is invalid")
        expected_ref = WorkClaimRef(claim.claim_id, claim.kind, claim.external_id)
        if notification.work_claim != expected_ref:
            raise KrabError("work-claim review notification claim link is inconsistent")
        if notification.untrusted_body != body:
            raise KrabError("work-claim review notification body is inconsistent")
        if expected_action == "submitted":
            if claim.assignee != notification.creator:
                raise KrabError("work-claim submission creator is not the assignee")
            if notification.recipient.handle != recipient_handle:
                raise KrabError("work-claim submission recipient is inconsistent")
        elif claim.assignee != notification.recipient:
            raise KrabError("work-claim verdict recipient is not the assignee")
        return WorkClaimReviewResult(
            action=expected_action,
            review_round=review_round,
            notification_item_id=notification_item_id,
            notification_event_seq=notification_event_seq,
            claim=claim,
            notification=notification,
        )

    def create_session_item(
        self,
        project_key: str,
        session_id: str,
        *,
        recipient_handle: str,
        title: str,
        body: str,
        idempotency_key: str,
        claim_id: str | None = None,
        completion_policy: str = "workflow",
        in_reply_to_item_id: str | None = None,
    ) -> SessionItem:
        try:
            key = validate_project_key(project_key)
            session = validate_krab_id(session_id, "ses")
        except ValueError as exc:
            raise KrabError(str(exc)) from exc
        recipient = _handle(recipient_handle)
        request_title = _text(
            title, label="session-item title", max_bytes=MAX_TITLE_BYTES
        )
        request_body = _text(body, label="session-item body", max_bytes=MAX_BODY_BYTES)
        if not request_title:
            raise KrabError("invalid session-item title")
        if not request_body:
            raise KrabError("invalid session-item body")
        request_key = _idempotency_key(idempotency_key)
        if (
            not isinstance(completion_policy, str)
            or completion_policy not in COMPLETION_POLICIES
        ):
            raise KrabError("invalid completion policy")
        request: dict[str, Any] = {
            "to": recipient,
            "title": request_title,
            "body": request_body,
        }
        if claim_id is not None:
            try:
                request["claim_id"] = validate_krab_id(claim_id, "clm")
            except ValueError as exc:
                raise KrabError(str(exc)) from exc
        if in_reply_to_item_id is not None:
            try:
                request["in_reply_to_item_id"] = validate_krab_id(
                    in_reply_to_item_id, "itm"
                )
            except ValueError as exc:
                raise KrabError(str(exc)) from exc
        if completion_policy != "workflow":
            request["completion_policy"] = completion_policy
        response = self._request(
            "/v1/projects/"
            + quote(key, safe="")
            + "/sessions/"
            + quote(session, safe="")
            + "/items",
            method="POST",
            payload=request,
            idempotency_key=request_key,
            expected_status=201,
        )
        return _session_item(
            response,
            project_key=key,
            session_id=session,
            item_id=None,
            created=True,
        )

    def change_session_item_status(
        self,
        project_key: str,
        session_id: str,
        item_id: str,
        *,
        status: str,
        expected_version: int,
        note: str | None,
        idempotency_key: str,
    ) -> SessionItem:
        try:
            key = validate_project_key(project_key)
            session = validate_krab_id(session_id, "ses")
            item = validate_krab_id(item_id, "itm")
        except ValueError as exc:
            raise KrabError(str(exc)) from exc
        target_status = _item_status(status) or ""
        if (
            isinstance(expected_version, bool)
            or not isinstance(expected_version, int)
            or expected_version < 1
        ):
            raise KrabError("expected version must be a positive integer")
        request_note = (
            None
            if note is None
            else _text(note, label="session-item note", max_bytes=MAX_NOTE_BYTES)
        )
        if request_note == "":
            raise KrabError("invalid session-item note")
        if target_status in {"open.needs_changes", "closed.rejected"} and (
            request_note is None
        ):
            raise KrabError("session-item status requires a note")
        request: dict[str, Any] = {
            "status": target_status,
            "expected_version": expected_version,
        }
        if request_note is not None:
            request["note"] = request_note
        response = self._request(
            "/v1/projects/"
            + quote(key, safe="")
            + "/sessions/"
            + quote(session, safe="")
            + "/items/"
            + quote(item, safe="")
            + "/status",
            method="PATCH",
            payload=request,
            idempotency_key=_idempotency_key(idempotency_key),
        )
        changed = _session_item(
            response,
            project_key=key,
            session_id=session,
            item_id=item,
            created=True,
        )
        if changed.status != target_status:
            raise KrabError("session-item status response does not match the request")
        if changed.version != expected_version + 1:
            raise KrabError("session-item status response version is inconsistent")
        return changed

    def get_session_item(
        self, project_key: str, session_id: str, item_id: str
    ) -> SessionItem:
        try:
            key = validate_project_key(project_key)
            session = validate_krab_id(session_id, "ses")
            item = validate_krab_id(item_id, "itm")
        except ValueError as exc:
            raise KrabError(str(exc)) from exc
        response = self._request(
            "/v1/projects/"
            + quote(key, safe="")
            + "/sessions/"
            + quote(session, safe="")
            + "/items/"
            + quote(item, safe="")
        )
        return _session_item(
            response,
            project_key=key,
            session_id=session,
            item_id=item,
            created=False,
        )

    def remind_session_item(
        self,
        project_key: str,
        session_id: str,
        item_id: str,
        *,
        idempotency_key: str,
    ) -> SessionItemReminder:
        try:
            key = validate_project_key(project_key)
            session = validate_krab_id(session_id, "ses")
            item = validate_krab_id(item_id, "itm")
        except ValueError as exc:
            raise KrabError(str(exc)) from exc
        request_key = _idempotency_key(idempotency_key)
        response = _exact_object(
            self._request(
                "/v1/projects/"
                + quote(key, safe="")
                + "/sessions/"
                + quote(session, safe="")
                + "/items/"
                + quote(item, safe="")
                + "/notify",
                method="POST",
                payload={},
                idempotency_key=request_key,
                expected_status=202,
            ),
            fields={"trusted_metadata"},
            label="session-item reminder response",
        )
        metadata = _exact_object(
            response["trusted_metadata"],
            fields={
                "event_seq",
                "kind",
                "project_key",
                "session_id",
                "item_id",
                "recipient_id",
            },
            label="session-item reminder metadata",
        )
        if metadata["kind"] != "item.reminded":
            raise KrabError("invalid session-item reminder kind")
        if metadata["project_key"] != key:
            raise KrabError("session-item reminder project does not match the request")
        if metadata["session_id"] != session:
            raise KrabError("session-item reminder session does not match the request")
        if metadata["item_id"] != item:
            raise KrabError("session-item reminder item does not match the request")
        try:
            recipient_id = validate_krab_id(metadata["recipient_id"], "usr")
        except ValueError as exc:
            raise KrabError("invalid session-item reminder recipient") from exc
        return SessionItemReminder(
            event_seq=_integer(
                metadata["event_seq"], minimum=1, label="reminder event sequence"
            ),
            project_key=key,
            session_id=session,
            item_id=item,
            recipient_id=recipient_id,
        )

    def activity(
        self,
        project_key: str,
        *,
        after: int = 0,
        limit: int = 50,
        wait: int = 0,
    ) -> ActivityPage:
        try:
            key = validate_project_key(project_key)
        except ValueError as exc:
            raise KrabError(str(exc)) from exc
        if isinstance(after, bool) or not isinstance(after, int) or after < 0:
            raise KrabError("after must be a non-negative integer")
        if (
            isinstance(limit, bool)
            or not isinstance(limit, int)
            or not 1 <= limit <= 100
        ):
            raise KrabError("limit must be between 1 and 100")
        if isinstance(wait, bool) or not isinstance(wait, int) or not 0 <= wait <= 30:
            raise KrabError("wait must be between 0 and 30")
        payload = _exact_object(
            self._request(
                "/v1/projects/" + quote(key, safe="") + "/activity",
                {"after": after, "limit": limit, "wait": wait},
            ),
            fields={"trusted_metadata", "events"},
            label="activity response",
        )
        metadata = _exact_object(
            payload["trusted_metadata"],
            fields={"project_key", "after", "next_cursor"},
            label="activity metadata",
        )
        response_key = metadata["project_key"]
        if response_key != key:
            raise KrabError("activity response project does not match the request")
        response_after = _integer(metadata["after"], minimum=0, label="activity after")
        if response_after != after:
            raise KrabError("activity response cursor does not match the request")
        next_cursor = _integer(
            metadata["next_cursor"], minimum=0, label="activity next cursor"
        )
        entries = payload["events"]
        if not isinstance(entries, list) or len(entries) > limit:
            raise KrabError("invalid activity event list")
        events = tuple(self._activity_event(entry, key) for entry in entries)
        if any(
            current.event_seq <= previous.event_seq
            for previous, current in zip(events, events[1:], strict=False)
        ):
            raise KrabError("activity events are not strictly ordered")
        expected_cursor = events[-1].event_seq if events else after
        if next_cursor != expected_cursor:
            raise KrabError("activity next cursor does not match its events")
        return ActivityPage(
            project_key=key,
            after=after,
            next_cursor=next_cursor,
            events=events,
        )

    @staticmethod
    def _activity_event(value: object, project_key: str) -> ActivityEvent:
        event = _exact_object(
            value,
            fields={"trusted_metadata", "untrusted_text"},
            label="activity event",
        )
        metadata_fields = {
            "event_seq",
            "kind",
            "project_key",
            "session_id",
            "item_id",
            "actor",
            "creator",
            "recipient",
            "work_claim",
            "from_status",
            "to_status",
            "current_status",
            "version",
            "created_at",
        }
        raw_metadata = event["trusted_metadata"]
        if isinstance(raw_metadata, dict) and "completion_policy" in raw_metadata:
            metadata_fields.add("completion_policy")
        metadata = _exact_object(
            raw_metadata,
            fields=metadata_fields,
            label="activity event metadata",
        )
        text = _exact_object(
            event["untrusted_text"], fields={"title"}, label="activity event text"
        )
        if metadata["project_key"] != project_key:
            raise KrabError("activity event belongs to another project")
        kind = metadata["kind"]
        if not isinstance(kind, str) or kind not in EVENT_KINDS:
            raise KrabError("invalid activity event kind")
        try:
            session_id = validate_krab_id(metadata["session_id"], "ses")
            item_id = validate_krab_id(metadata["item_id"], "itm")
        except ValueError as exc:
            raise KrabError("invalid activity object ID") from exc
        from_status = _item_status(metadata["from_status"], nullable=True)
        to_status = _item_status(metadata["to_status"], nullable=True)
        current_status = _item_status(metadata["current_status"]) or ""
        completion_policy = _completion_policy(
            metadata.get("completion_policy", "workflow"),
            statuses=(from_status, to_status, current_status),
            label="activity event",
        )
        return ActivityEvent(
            event_seq=_integer(
                metadata["event_seq"], minimum=1, label="event sequence"
            ),
            kind=kind,
            project_key=project_key,
            session_id=session_id,
            item_id=item_id,
            actor=_user_ref(metadata["actor"], "event actor"),
            creator=_user_ref(metadata["creator"], "event creator"),
            recipient=_user_ref(metadata["recipient"], "event recipient"),
            work_claim=_work_claim(metadata["work_claim"]),
            from_status=from_status,
            to_status=to_status,
            current_status=current_status,
            version=_integer(metadata["version"], minimum=1, label="item version"),
            created_at=_timestamp(metadata["created_at"], label="event timestamp"),
            untrusted_title=_text(
                text["title"], label="work-item title", max_bytes=512
            ),
            completion_policy=completion_policy,
        )
