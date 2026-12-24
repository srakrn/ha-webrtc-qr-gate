"""Form parsing helpers for the server-rendered administration UI."""

from __future__ import annotations

import re
from datetime import datetime, time
from zoneinfo import ZoneInfo

from schimudtaccess.credentials import RecurringWindow
from schimudtaccess.timeutils import ensure_utc

_DAY_NAMES = {
    "mon": 0,
    "monday": 0,
    "tue": 1,
    "tues": 1,
    "tuesday": 1,
    "wed": 2,
    "wednesday": 2,
    "thu": 3,
    "thur": 3,
    "thurs": 3,
    "thursday": 3,
    "fri": 4,
    "friday": 4,
    "sat": 5,
    "saturday": 5,
    "sun": 6,
    "sunday": 6,
}
_TIME_RANGE_RE = re.compile(r"^\s*(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})\s*$")
_DAY_TOKEN_RE = re.compile(r"^([A-Za-z]+|\d)(?:\s*-\s*([A-Za-z]+|\d))?$")


def parse_local_datetime(value: str, timezone_name: str) -> datetime | None:
    cleaned = value.strip()
    if not cleaned:
        return None
    try:
        parsed = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValueError("invalid date/time value") from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=ZoneInfo(timezone_name))
    return ensure_utc(parsed)


def parse_access_points(value: str) -> list[str]:
    parts = [part.strip() for part in re.split(r"[,\n]+", value)]
    points = [part for part in parts if part]
    if not points:
        return []
    return points


def _parse_day(token: str) -> int:
    lowered = token.strip().lower()
    if lowered in _DAY_NAMES:
        return _DAY_NAMES[lowered]
    if lowered.isdigit():
        number = int(lowered)
        if 0 <= number <= 6:
            return number
    raise ValueError(f"unknown day {token!r}")


def _parse_days(expression: str) -> frozenset[int]:
    days: set[int] = set()
    tokens = [token.strip() for token in expression.split(",") if token.strip()]
    if not tokens:
        raise ValueError("missing days")
    for token in tokens:
        match = _DAY_TOKEN_RE.fullmatch(token)
        if match is None:
            raise ValueError(f"invalid day expression {token!r}")
        start = _parse_day(match.group(1))
        if match.group(2) is None:
            days.add(start)
        else:
            end = _parse_day(match.group(2))
            if start <= end:
                days.update(range(start, end + 1))
            else:
                days.update(range(start, 7))
                days.update(range(0, end + 1))
    return frozenset(days)


def _parse_time_range(expression: str) -> tuple[time, time]:
    match = _TIME_RANGE_RE.fullmatch(expression)
    if match is None:
        raise ValueError("time range must be HH:MM-HH:MM")
    start_hour, start_minute, end_hour, end_minute = (int(part) for part in match.groups())
    if not (0 <= start_hour <= 23 and 0 <= end_hour <= 23):
        raise ValueError("hours must be between 0 and 23")
    if not (0 <= start_minute <= 59 and 0 <= end_minute <= 59):
        raise ValueError("minutes must be between 0 and 59")
    return time(start_hour, start_minute), time(end_hour, end_minute)


def parse_recurring_windows(text: str) -> tuple[RecurringWindow, ...]:
    windows: list[RecurringWindow] = []
    for line_number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2:
            raise ValueError(
                f"line {line_number}: expected 'DAYS HH:MM-HH:MM' "
                "(for example 'Mon-Fri 09:00-17:00')"
            )
        try:
            days = _parse_days(parts[0])
            start, end = _parse_time_range(parts[1])
            windows.append(RecurringWindow(days=days, start=start, end=end))
        except ValueError as exc:
            raise ValueError(f"line {line_number}: {exc}") from exc
    return tuple(windows)
