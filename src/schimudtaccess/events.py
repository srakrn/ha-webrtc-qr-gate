"""Structured access and action event payloads safe to publish externally."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from schimudtaccess.timeutils import format_timestamp


@dataclass(frozen=True, slots=True)
class ActionEvent:
    """One configured action attempt without Home Assistant credentials."""

    action_id: str
    result: str
    detail: str

    def to_dict(self) -> dict[str, str]:
        return {"action_id": self.action_id, "result": self.result, "detail": self.detail}


@dataclass(frozen=True, slots=True)
class AccessEvent:
    """A single access decision and its action outcomes, without raw tokens."""

    audit_event_id: int | None
    timestamp: datetime
    credential_id: str | None
    credential_name: str | None
    authorised: bool
    denial_reason: str | None
    action_set: str | None = None
    action_result: str | None = None
    action_results: tuple[ActionEvent, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "audit_event_id": self.audit_event_id,
            "timestamp": format_timestamp(self.timestamp),
            "credential_id": self.credential_id,
            "credential_name": self.credential_name,
            "authorised": self.authorised,
            "denial_reason": self.denial_reason,
            "action_set": self.action_set,
            "action_result": self.action_result,
            "action_results": [result.to_dict() for result in self.action_results],
        }


@dataclass(frozen=True, slots=True)
class GenericQrEvent:
    """A non-credential QR detection reported without its decoded content."""

    timestamp: datetime
    qr_fingerprint: str
    action_set: str | None = None
    action_result: str | None = None
    action_results: tuple[ActionEvent, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "timestamp": format_timestamp(self.timestamp),
            "qr_fingerprint": self.qr_fingerprint,
            "action_set": self.action_set,
            "action_result": self.action_result,
            "action_results": [result.to_dict() for result in self.action_results],
        }
