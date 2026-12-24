"""Duplicate-scan suppression.

A credential is reported once when it first appears, then suppressed for as
long as it stays continuously visible (allowing for brief missed detections).
It only becomes reportable again after absence has been observed for the
configured suppression window. Missing observations do not count.
"""

from __future__ import annotations

from collections.abc import Iterable


class DuplicateSuppressor:
    def __init__(self, absence_seconds: float = 5.0) -> None:
        if absence_seconds <= 0:
            raise ValueError("absence_seconds must be positive")
        self._absence_seconds = absence_seconds
        self._last_seen: dict[str, float] = {}
        self._absent_since: dict[str, float] = {}

    def filter(self, now: float, token_hashes: Iterable[str]) -> tuple[str, ...]:
        """Return hashes that should trigger action, updating visibility state."""
        visible = dict.fromkeys(token_hashes)

        for existing_hash in tuple(self._last_seen):
            if existing_hash in visible:
                self._absent_since.pop(existing_hash, None)
                continue
            absent_since = self._absent_since.setdefault(existing_hash, now)
            if now - absent_since >= self._absence_seconds:
                del self._last_seen[existing_hash]
                del self._absent_since[existing_hash]

        emitted: list[str] = []
        for token_hash in visible:
            if token_hash not in self._last_seen:
                emitted.append(token_hash)
            self._last_seen[token_hash] = now
        return tuple(emitted)

    def interrupt_observations(self) -> None:
        """Discard incomplete absence windows while keeping codes suppressed."""
        self._absent_since.clear()

    def last_seen(self, token_hash: str) -> float | None:
        return self._last_seen.get(token_hash)

    def __len__(self) -> int:
        return len(self._last_seen)
