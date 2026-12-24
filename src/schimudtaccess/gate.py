"""Gate controller adapters and safety state model."""

from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol
from urllib.parse import quote

import httpx

from schimudtaccess.config import Settings
from schimudtaccess.credentials import GateCommandResult
from schimudtaccess.timeutils import utc_now

logger = logging.getLogger(__name__)


class GateState(StrEnum):
    CLOSED = "closed"
    OPEN = "open"
    MOVING = "moving"
    UNKNOWN = "unknown"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class GateStatus:
    state: GateState
    observed_at: datetime
    detail: str = ""


@dataclass(frozen=True, slots=True)
class GateCommandOutcome:
    result: GateCommandResult
    detail: str = ""


class GateController(Protocol):
    def get_state(self) -> GateStatus: ...

    def open_gate(self) -> GateCommandOutcome: ...

    def health(self) -> bool: ...

    def close(self) -> None: ...


class MockGateController:
    """In-memory gate controller for tests and dry hardware-free simulation.

    It never talks to Home Assistant or any physical device. By default a
    submitted open command transitions the simulated state to ``OPEN`` so
    confirmation paths can be exercised.
    """

    def __init__(
        self,
        *,
        initial_state: GateState = GateState.CLOSED,
        state_after_open: GateState | None = GateState.OPEN,
        open_result: GateCommandResult = GateCommandResult.SUBMITTED,
        healthy: bool = True,
    ) -> None:
        self._lock = threading.Lock()
        self._state = initial_state
        self._state_after_open = state_after_open
        self._open_result = open_result
        self._healthy = healthy
        self._commands: list[datetime] = []

    def get_state(self) -> GateStatus:
        with self._lock:
            return GateStatus(
                state=self._state,
                observed_at=utc_now(),
                detail="mock gate controller",
            )

    def open_gate(self) -> GateCommandOutcome:
        now = utc_now()
        with self._lock:
            self._commands.append(now)
            if (
                self._open_result is GateCommandResult.SUBMITTED
                and self._state_after_open is not None
            ):
                self._state = self._state_after_open
            return GateCommandOutcome(result=self._open_result, detail="mock gate command")

    def health(self) -> bool:
        with self._lock:
            return self._healthy

    def close(self) -> None:
        return None

    def set_state(self, state: GateState) -> None:
        with self._lock:
            self._state = state

    def set_state_after_open(self, state: GateState | None) -> None:
        with self._lock:
            self._state_after_open = state

    def set_open_result(self, result: GateCommandResult) -> None:
        with self._lock:
            self._open_result = result

    def set_healthy(self, healthy: bool) -> None:
        with self._lock:
            self._healthy = healthy

    @property
    def commands(self) -> tuple[datetime, ...]:
        with self._lock:
            return tuple(self._commands)


class HomeAssistantGateController:
    """Home Assistant REST adapter for the state-guarded template cover.

    Only ``cover.open_cover`` is ever called. Closing and toggling commands are
    not implemented, preserving the existing gate safety mechanisms.
    """

    def __init__(
        self,
        settings: Settings,
        *,
        client: httpx.Client | None = None,
    ) -> None:
        token = settings.ha_token.get_secret_value() if settings.ha_token is not None else ""
        if not settings.ha_url or not token:
            raise ValueError("Home Assistant URL and token are required for the HA gate controller")
        if not settings.ha_gate_entity_id or not settings.ha_gate_state_entity_id:
            raise ValueError("Home Assistant gate and gate-state entity IDs are required")
        self._base_url = settings.ha_url.rstrip("/")
        self._gate_entity_id = settings.ha_gate_entity_id
        self._state_entity_id = settings.ha_gate_state_entity_id
        self._headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        }
        self._owns_client = client is None
        self._client = client or httpx.Client(
            timeout=settings.ha_timeout_seconds,
            verify=settings.ha_verify_tls,
            follow_redirects=False,
            headers=self._headers,
        )

    def __repr__(self) -> str:
        return (
            f"HomeAssistantGateController(base_url={self._base_url!r}, "
            f"gate_entity_id={self._gate_entity_id!r})"
        )

    def get_state(self) -> GateStatus:
        entity = quote(self._state_entity_id, safe="._-")
        try:
            response = self._client.get(
                f"{self._base_url}/api/states/{entity}", headers=self._headers
            )
        except httpx.TimeoutException:
            return GateStatus(GateState.UNAVAILABLE, utc_now(), "state request timed out")
        except httpx.HTTPError as exc:
            return GateStatus(
                GateState.UNAVAILABLE, utc_now(), f"state request failed ({type(exc).__name__})"
            )
        if response.status_code != 200:
            return GateStatus(
                GateState.UNAVAILABLE, utc_now(), f"state request HTTP {response.status_code}"
            )
        try:
            payload = response.json()
            raw_state = str(payload["state"]).strip().lower()
        except (ValueError, KeyError, TypeError):
            return GateStatus(GateState.UNKNOWN, utc_now(), "invalid state response")
        if raw_state == "closed":
            return GateStatus(GateState.CLOSED, utc_now(), "closed")
        if raw_state == "open":
            return GateStatus(GateState.OPEN, utc_now(), raw_state)
        if raw_state in {"opening", "closing"}:
            return GateStatus(GateState.MOVING, utc_now(), raw_state)
        if raw_state == "unavailable":
            return GateStatus(GateState.UNAVAILABLE, utc_now(), "entity unavailable")
        return GateStatus(GateState.UNKNOWN, utc_now(), f"unexpected state {raw_state!r}")

    def open_gate(self) -> GateCommandOutcome:
        try:
            response = self._client.post(
                f"{self._base_url}/api/services/cover/open_cover",
                json={"entity_id": self._gate_entity_id},
                headers=self._headers,
            )
        except httpx.TimeoutException:
            return GateCommandOutcome(
                GateCommandResult.AMBIGUOUS, "open command timed out; not retried"
            )
        except httpx.HTTPError as exc:
            return GateCommandOutcome(
                GateCommandResult.AMBIGUOUS,
                f"open command transport error ({type(exc).__name__}); not retried",
            )
        if 200 <= response.status_code < 300:
            return GateCommandOutcome(GateCommandResult.SUBMITTED, f"HTTP {response.status_code}")
        if 400 <= response.status_code < 500:
            return GateCommandOutcome(
                GateCommandResult.FAILED, f"HTTP {response.status_code}; not retried"
            )
        return GateCommandOutcome(
            GateCommandResult.AMBIGUOUS,
            f"HTTP {response.status_code}; not retried",
        )

    def health(self) -> bool:
        try:
            response = self._client.get(
                f"{self._base_url}/api/", headers=self._headers, timeout=2.0
            )
        except httpx.HTTPError:
            return False
        return response.status_code == 200

    def close(self) -> None:
        if self._owns_client:
            self._client.close()


class UnavailableGateController:
    """Fail-closed controller used when explicit HA configuration is incomplete."""

    def __init__(self, detail: str) -> None:
        self._detail = detail

    def get_state(self) -> GateStatus:
        return GateStatus(GateState.UNAVAILABLE, utc_now(), self._detail)

    def open_gate(self) -> GateCommandOutcome:
        return GateCommandOutcome(GateCommandResult.FAILED, self._detail)

    def health(self) -> bool:
        return False

    def close(self) -> None:
        return None


def build_gate_controller(
    settings: Settings,
    *,
    client: httpx.Client | None = None,
) -> GateController:
    if settings.gate_controller == "mock":
        controller: GateController = MockGateController()
        if not settings.dry_run:
            logger.warning(
                "gate_controller=mock active with dry_run=false: "
                "access decisions use a simulated gate and never actuate hardware"
            )
        return controller
    try:
        return HomeAssistantGateController(settings, client=client)
    except ValueError as exc:
        logger.error("Home Assistant gate controller unavailable: %s", exc)
        return UnavailableGateController(str(exc))
