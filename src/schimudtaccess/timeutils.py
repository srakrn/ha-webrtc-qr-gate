"""Timestamp helpers shared by storage and the credential engine.

All timestamps persisted in SQLite are timezone-aware UTC values in ISO 8601
format with a fixed-width microsecond component so string ordering matches
chronological ordering.
"""

from __future__ import annotations

from datetime import UTC, datetime


def utc_now() -> datetime:
    """Return the current time as a timezone-aware UTC datetime."""
    return datetime.now(UTC)


def ensure_utc(value: datetime) -> datetime:
    """Validate that ``value`` is timezone-aware and convert it to UTC."""
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamps must be timezone-aware")
    return value.astimezone(UTC)


def format_timestamp(value: datetime) -> str:
    """Serialise a timezone-aware datetime in canonical UTC form."""
    return ensure_utc(value).isoformat(timespec="microseconds")


def parse_timestamp(value: str) -> datetime:
    """Parse a stored canonical timestamp and return it as a UTC datetime."""
    parsed = datetime.fromisoformat(value)
    return ensure_utc(parsed)
