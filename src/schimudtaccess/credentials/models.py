"""Credential domain models, validation rules and audit event types."""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, time
from enum import StrEnum
from typing import Any

from schimudtaccess.credentials.tokens import build_payload

_ACCESS_POINT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_ACTION_SET_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_TIME_FORMAT = "%H:%M"


class CredentialValidationError(ValueError):
    """Raised when credential input violates the engine's validation rules."""


class CredentialNotFoundError(LookupError):
    """Raised when a credential identifier does not exist."""


class AuditEventNotFoundError(LookupError):
    """Raised when an audit event identifier does not exist."""


class CredentialType(StrEnum):
    PERMANENT = "permanent"
    TEMPORARY = "temporary"
    SINGLE_USE = "single_use"
    LIMITED_USE = "limited_use"
    RECURRING = "recurring"


class DenialReason(StrEnum):
    UNKNOWN_CREDENTIAL = "unknown_credential"
    REVOKED = "revoked"
    NOT_YET_VALID = "not_yet_valid"
    EXPIRED = "expired"
    USAGE_LIMIT_REACHED = "usage_limit_reached"
    ACCESS_POINT_NOT_PERMITTED = "access_point_not_permitted"
    OUTSIDE_SCHEDULE = "outside_schedule"
    ENGINE_UNAVAILABLE = "engine_unavailable"
    ACTION_SET_UNAVAILABLE = "action_set_unavailable"
    GATE_NOT_CLOSED = "gate_not_closed"
    GATE_STATE_UNKNOWN = "gate_state_unknown"
    GATE_STATE_UNAVAILABLE = "gate_state_unavailable"


class GateCommandResult(StrEnum):
    CANCELLED = "cancelled"
    SUBMITTED = "submitted"
    FAILED = "failed"
    AMBIGUOUS = "ambiguous"


@dataclass(frozen=True, slots=True)
class RecurringWindow:
    """A local-time access window.

    ``days`` uses Python weekday numbering (Monday = 0 .. Sunday = 6) and
    refers to the day on which the window starts. If ``end`` is earlier than
    ``start`` the window crosses midnight into the following day.
    """

    days: frozenset[int]
    start: time
    end: time

    def __post_init__(self) -> None:
        if not self.days:
            raise CredentialValidationError("recurring window requires at least one day")
        for day in self.days:
            if isinstance(day, bool) or not isinstance(day, int) or not 0 <= day <= 6:
                raise CredentialValidationError("recurring window days must be integers 0-6")
        if not isinstance(self.days, frozenset):
            object.__setattr__(self, "days", frozenset(self.days))
        _validate_naive_time(self.start, "start")
        _validate_naive_time(self.end, "end")
        if self.start == self.end:
            raise CredentialValidationError(
                "recurring window start and end must differ (use separate windows for 24h)"
            )

    def matches(self, local_time: datetime) -> bool:
        """Return whether ``local_time`` falls in this window (end exclusive)."""
        if local_time.tzinfo is None:
            raise ValueError("local_time must be timezone-aware")
        current_day = local_time.weekday()
        current_time = local_time.time().replace(tzinfo=None)
        if self.start < self.end:
            return current_day in self.days and self.start <= current_time < self.end
        # Overnight window: start day must be listed; after midnight belongs to
        # the previous start day.
        if current_day in self.days and current_time >= self.start:
            return True
        previous_day = (current_day - 1) % 7
        return previous_day in self.days and current_time < self.end

    def to_dict(self) -> dict[str, Any]:
        return {
            "days": sorted(self.days),
            "start": self.start.strftime(_TIME_FORMAT),
            "end": self.end.strftime(_TIME_FORMAT),
        }

    @classmethod
    def from_dict(cls, raw: object) -> RecurringWindow:
        if not isinstance(raw, dict):
            raise CredentialValidationError("recurring window must be an object")
        days_raw = raw.get("days")
        start_raw = raw.get("start")
        end_raw = raw.get("end")
        if not isinstance(days_raw, list) or not all(
            isinstance(day, int) and not isinstance(day, bool) for day in days_raw
        ):
            raise CredentialValidationError("recurring window days must be a list of integers")
        if not isinstance(start_raw, str) or not isinstance(end_raw, str):
            raise CredentialValidationError("recurring window times must be strings")
        try:
            start = time.fromisoformat(start_raw)
            end = time.fromisoformat(end_raw)
        except ValueError as exc:
            raise CredentialValidationError("recurring window times must be HH:MM") from exc
        return cls(days=frozenset(days_raw), start=start, end=end)


def _validate_naive_time(value: time, field_name: str) -> None:
    if not isinstance(value, time):
        raise CredentialValidationError(f"recurring window {field_name} must be a time")
    if value.tzinfo is not None:
        raise CredentialValidationError(
            f"recurring window {field_name} must be local time without a timezone"
        )


@dataclass(frozen=True, slots=True)
class Credential:
    id: str
    name: str
    token_hash: str
    credential_type: CredentialType
    valid_from: datetime
    valid_until: datetime | None
    max_uses: int | None
    use_count: int
    permitted_access_points: tuple[str, ...]
    action_set: str | None
    recurring_windows: tuple[RecurringWindow, ...]
    notes: str
    created_at: datetime
    revoked_at: datetime | None
    last_accessed_at: datetime | None

    @property
    def fingerprint(self) -> str:
        return self.token_hash[:12]

    @property
    def remaining_uses(self) -> int | None:
        if self.max_uses is None:
            return None
        return max(0, self.max_uses - self.use_count)


@dataclass(frozen=True, slots=True)
class IssuedCredential:
    """Result of credential creation.

    The raw token is returned exactly once and is deliberately hidden from the
    default ``repr``. Callers should render a QR code or hand it to the user
    and then discard it; it is never stored or logged.
    """

    credential: Credential
    token: str = field(repr=False)

    @property
    def payload(self) -> str:
        """Return the compact ``sa:v2:<token>`` QR payload."""
        return build_payload(self.token)

    def __repr__(self) -> str:
        return f"IssuedCredential(credential={self.credential!r}, token=<redacted>)"


@dataclass(frozen=True, slots=True)
class AccessDecision:
    authorised: bool
    reason: DenialReason | None
    credential: Credential | None
    fingerprint: str


@dataclass(frozen=True, slots=True)
class Redemption:
    """Atomic redemption result and its audit event id (if one was recorded)."""

    decision: AccessDecision
    audit_event_id: int | None
    remaining_uses: int | None


@dataclass(frozen=True, slots=True)
class AuditEvent:
    id: int
    timestamp: datetime
    credential_id: str | None
    credential_fingerprint: str
    access_point: str
    authorised: bool
    denial_reason: DenialReason | None
    gate_command_result: str | None
    gate_confirmed_at: datetime | None
    action_set: str | None = None
    action_result: str | None = None


@dataclass(frozen=True, slots=True)
class AuditSummary:
    total_authorised: int
    total_denied: int
    last_authorised_at: datetime | None
    last_denied_at: datetime | None


def normalize_access_point(value: str) -> str:
    if not isinstance(value, str):
        raise CredentialValidationError("access point must be a string")
    cleaned = value.strip()
    if _ACCESS_POINT_RE.fullmatch(cleaned) is None:
        raise CredentialValidationError(
            "access point must be 1-64 chars of letters, digits, '.', '_' or '-'"
        )
    return cleaned


def normalize_action_set(value: str | None) -> str | None:
    if value is None:
        return None
    cleaned = value.strip()
    if _ACTION_SET_RE.fullmatch(cleaned) is None:
        raise CredentialValidationError(
            "action set must be 1-64 chars of letters, digits, '.', '_' or '-'"
        )
    return cleaned


def normalize_access_points(values: Iterable[str]) -> tuple[str, ...]:
    if isinstance(values, str | bytes):
        raise CredentialValidationError(
            "permitted access points must be a collection, not a string"
        )
    normalized: list[str] = []
    seen: set[str] = set()
    for value in values:
        point = normalize_access_point(value)
        if point in seen:
            raise CredentialValidationError(f"duplicate access point: {point!r}")
        seen.add(point)
        normalized.append(point)
    if not normalized:
        raise CredentialValidationError("at least one permitted access point is required")
    return tuple(normalized)
