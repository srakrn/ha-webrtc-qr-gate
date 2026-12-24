"""Structured access and gate event payloads safe to publish externally."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from schimudtaccess.timeutils import format_timestamp


@dataclass(frozen=True, slots=True)
class AccessEvent:
    """A single access decision/command event without raw bearer tokens."""

    audit_event_id: int | None
    timestamp: datetime
    credential_id: str | None
    credential_name: str | None
    access_point: str
    authorised: bool
    denial_reason: str | None
    gate_command_result: str | None
    gate_confirmed_at: datetime | None
    gate_confirmation: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "audit_event_id": self.audit_event_id,
            "timestamp": format_timestamp(self.timestamp),
            "credential_id": self.credential_id,
            "credential_name": self.credential_name,
            "access_point": self.access_point,
            "authorised": self.authorised,
            "denial_reason": self.denial_reason,
            "gate_command_result": self.gate_command_result,
            "gate_confirmed_at": (
                None if self.gate_confirmed_at is None else format_timestamp(self.gate_confirmed_at)
            ),
            "gate_confirmation": self.gate_confirmation,
        }
