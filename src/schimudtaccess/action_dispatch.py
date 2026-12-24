"""At-most-once action dispatch, persistent cooldowns and dispatch auditing."""

from __future__ import annotations

import logging
import threading
import uuid
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol

import httpx

from schimudtaccess.actions import Action, ActionPlan, AutomationAction
from schimudtaccess.config import Settings
from schimudtaccess.db import Database, DatabaseError
from schimudtaccess.timeutils import ensure_utc, format_timestamp, utc_now

logger = logging.getLogger(__name__)


class ActionResult(StrEnum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    AMBIGUOUS = "ambiguous"
    SKIPPED = "skipped"
    THROTTLED = "throttled"


@dataclass(frozen=True, slots=True)
class TriggerOutcome:
    result: ActionResult
    detail: str
    ha_reachable: bool | None = None


class AutomationClient(Protocol):
    def trigger(self, automation: str) -> TriggerOutcome: ...

    def check_connection(self) -> TriggerOutcome: ...


class UnconfiguredAutomationClient:
    def trigger(self, automation: str) -> TriggerOutcome:
        return TriggerOutcome(
            ActionResult.REJECTED,
            "Home Assistant is not configured; action was not sent",
            None,
        )

    def check_connection(self) -> TriggerOutcome:
        return TriggerOutcome(
            ActionResult.REJECTED,
            "Home Assistant is not configured; connection was not tested",
            None,
        )


class HttpAutomationClient:
    """Calls Home Assistant's automation trigger service exactly once."""

    def __init__(
        self,
        settings: Settings,
        *,
        client: httpx.Client | None = None,
    ) -> None:
        self._base_url = settings.ha_url.rstrip("/")
        token = settings.ha_token.get_secret_value() if settings.ha_token is not None else ""
        self._headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._timeout = settings.ha_timeout_seconds
        self._verify = settings.ha_verify_tls
        self._client = client
        self._lock = threading.Lock()

    def trigger(self, automation: str) -> TriggerOutcome:
        if not self._base_url or not self._headers:
            return TriggerOutcome(
                ActionResult.REJECTED,
                "Home Assistant is not configured; action was not sent",
                None,
            )
        url = f"{self._base_url}/api/services/automation/trigger"
        try:
            response = self._post(url, automation)
        except httpx.TimeoutException:
            return TriggerOutcome(
                ActionResult.AMBIGUOUS,
                "Home Assistant request timed out; not retried",
                False,
            )
        except httpx.HTTPError:
            return TriggerOutcome(
                ActionResult.AMBIGUOUS,
                "Home Assistant request failed; not retried",
                False,
            )
        if 200 <= response.status_code < 300:
            return TriggerOutcome(ActionResult.ACCEPTED, "trigger accepted", True)
        if 400 <= response.status_code < 500:
            return TriggerOutcome(
                ActionResult.REJECTED,
                f"Home Assistant rejected the trigger (HTTP {response.status_code})",
                True,
            )
        return TriggerOutcome(
            ActionResult.AMBIGUOUS,
            f"Home Assistant returned HTTP {response.status_code}; not retried",
            True,
        )

    def check_connection(self) -> TriggerOutcome:
        if not self._base_url or not self._headers:
            return TriggerOutcome(
                ActionResult.REJECTED,
                "Home Assistant is not configured; connection was not tested",
                None,
            )
        url = f"{self._base_url}/api/"
        try:
            response = self._get(url)
        except httpx.TimeoutException:
            return TriggerOutcome(
                ActionResult.AMBIGUOUS,
                "Home Assistant connection timed out",
                False,
            )
        except httpx.HTTPError:
            return TriggerOutcome(
                ActionResult.AMBIGUOUS,
                "Home Assistant connection failed",
                False,
            )
        if 200 <= response.status_code < 300:
            return TriggerOutcome(
                ActionResult.ACCEPTED, "Home Assistant connection succeeded", True
            )
        if 400 <= response.status_code < 500:
            detail = (
                f"Home Assistant rejected credentials (HTTP {response.status_code})"
                if response.status_code in {401, 403}
                else f"Home Assistant returned HTTP {response.status_code}"
            )
            return TriggerOutcome(ActionResult.REJECTED, detail, True)
        return TriggerOutcome(
            ActionResult.AMBIGUOUS,
            f"Home Assistant returned HTTP {response.status_code}",
            True,
        )

    def _post(self, url: str, automation: str) -> httpx.Response:
        payload = {"entity_id": automation}
        if self._client is not None:
            return self._client.post(
                url, headers=self._headers, json=payload, timeout=self._timeout
            )
        with httpx.Client(timeout=self._timeout, verify=self._verify) as client:
            return client.post(url, headers=self._headers, json=payload)

    def _get(self, url: str) -> httpx.Response:
        if self._client is not None:
            return self._client.get(url, headers=self._headers, timeout=self._timeout)
        with httpx.Client(timeout=self._timeout, verify=self._verify) as client:
            return client.get(url, headers=self._headers)


@dataclass(frozen=True, slots=True)
class ActionAttempt:
    position: int
    action: Action
    result: ActionResult
    detail: str


@dataclass(frozen=True, slots=True)
class DispatchReport:
    action_set: str
    attempts: tuple[ActionAttempt, ...]
    ha_reachable: bool | None

    @property
    def result(self) -> ActionResult:
        for attempt in self.attempts:
            if attempt.result is not ActionResult.ACCEPTED:
                return attempt.result
        return ActionResult.ACCEPTED if self.attempts else ActionResult.SKIPPED


class DispatchLedger:
    """Persists the intent to invoke each action and its observed outcome."""

    def __init__(self, database: Database) -> None:
        self._database = database

    def start(
        self,
        *,
        audit_event_id: int | None,
        credential_fingerprint: str,
        plan: ActionPlan,
        at: datetime,
    ) -> str:
        dispatch_id = str(uuid.uuid4())
        try:
            with self._database.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    INSERT INTO action_dispatches (
                        id, audit_event_id, credential_fingerprint, action_set, started_at
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        dispatch_id,
                        audit_event_id,
                        credential_fingerprint,
                        plan.name,
                        format_timestamp(at),
                    ),
                )
                conn.executemany(
                    """
                    INSERT INTO action_attempts (
                        dispatch_id, position, action_id, kind, target, result
                    ) VALUES (?, ?, ?, ?, ?, 'pending')
                    """,
                    [
                        (dispatch_id, position, action.id, action.kind, action.automation)
                        for position, action in enumerate(plan.actions, start=1)
                    ],
                )
        except (DatabaseError, Exception) as exc:
            raise DispatchLedgerError("could not record action dispatch intent") from exc
        return dispatch_id

    def finish_attempt(
        self,
        dispatch_id: str,
        position: int,
        *,
        result: ActionResult,
        detail: str,
        at: datetime,
    ) -> None:
        try:
            with self._database.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    UPDATE action_attempts
                    SET result = ?, detail = ?, completed_at = ?
                    WHERE dispatch_id = ? AND position = ?
                    """,
                    (result.value, detail[:500], format_timestamp(at), dispatch_id, position),
                )
        except Exception as exc:
            logger.error(
                "could not record action result dispatch=%s action_position=%d error=%s",
                dispatch_id,
                position,
                type(exc).__name__,
            )
            return

    def complete(self, dispatch_id: str, *, at: datetime) -> None:
        try:
            with self._database.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE action_dispatches SET completed_at = ? WHERE id = ?",
                    (format_timestamp(at), dispatch_id),
                )
        except Exception as exc:
            logger.error(
                "could not mark dispatch complete dispatch=%s error=%s",
                dispatch_id,
                type(exc).__name__,
            )

    def attempts_for_audit(self, audit_event_id: int) -> list[dict[str, object]]:
        try:
            with self._database.connection() as conn:
                rows = conn.execute(
                    """
                    SELECT d.action_set, a.position, a.action_id, a.kind, a.target,
                           a.result, a.detail, a.completed_at
                    FROM action_attempts a
                    JOIN action_dispatches d ON d.id = a.dispatch_id
                    WHERE d.audit_event_id = ?
                    ORDER BY d.started_at, a.position
                    """,
                    (audit_event_id,),
                ).fetchall()
        except (DatabaseError, Exception):
            return []
        return [dict(row) for row in rows]


class DispatchLedgerError(RuntimeError):
    """Raised when dispatch intent cannot be persisted, so actions must not run."""


class ActionDispatcher:
    """Invokes each action at most once, in order, stopping on first failure."""

    def __init__(self, *, client: AutomationClient, ledger: DispatchLedger) -> None:
        self._client = client
        self._ledger = ledger

    def dispatch(
        self,
        plan: ActionPlan,
        *,
        audit_event_id: int | None,
        credential_fingerprint: str,
        at: datetime | None = None,
    ) -> DispatchReport:
        timestamp = ensure_utc(at if at is not None else utc_now())
        try:
            dispatch_id = self._ledger.start(
                audit_event_id=audit_event_id,
                credential_fingerprint=credential_fingerprint,
                plan=plan,
                at=timestamp,
            )
        except DispatchLedgerError as exc:
            logger.error("action dispatch not attempted: %s", exc)
            skipped_attempts = tuple(
                ActionAttempt(
                    position=position,
                    action=action,
                    result=ActionResult.SKIPPED,
                    detail="dispatch intent could not be recorded; not attempted",
                )
                for position, action in enumerate(plan.actions, start=1)
            )
            return DispatchReport(plan.name, skipped_attempts, None)

        attempts: list[ActionAttempt] = []
        stopped = False
        ha_reachable: bool | None = None
        for position, action in enumerate(plan.actions, start=1):
            if stopped:
                skipped = ActionAttempt(
                    position,
                    action,
                    ActionResult.SKIPPED,
                    "an earlier action did not complete successfully",
                )
                attempts.append(skipped)
                self._ledger.finish_attempt(
                    dispatch_id,
                    position,
                    result=skipped.result,
                    detail=skipped.detail,
                    at=ensure_utc(utc_now()),
                )
                continue
            outcome = self._invoke(action)
            if outcome.ha_reachable is not None:
                ha_reachable = outcome.ha_reachable
            attempts.append(ActionAttempt(position, action, outcome.result, outcome.detail))
            self._ledger.finish_attempt(
                dispatch_id,
                position,
                result=outcome.result,
                detail=outcome.detail,
                at=ensure_utc(utc_now()),
            )
            if outcome.result is not ActionResult.ACCEPTED:
                stopped = True
        self._ledger.complete(dispatch_id, at=ensure_utc(utc_now()))
        return DispatchReport(plan.name, tuple(attempts), ha_reachable)

    def check_connection(self) -> TriggerOutcome:
        try:
            return self._client.check_connection()
        except Exception as exc:
            logger.error("Home Assistant connection check failed error=%s", type(exc).__name__)
            return TriggerOutcome(
                ActionResult.AMBIGUOUS,
                f"connection test failed ({type(exc).__name__})",
                False,
            )

    def test_plan(self, plan: ActionPlan) -> DispatchReport:
        """Run an explicit admin test once, without ledger, cooldown or budget."""
        attempts: list[ActionAttempt] = []
        stopped = False
        ha_reachable: bool | None = None
        for position, action in enumerate(plan.actions, start=1):
            if stopped:
                attempts.append(
                    ActionAttempt(
                        position,
                        action,
                        ActionResult.SKIPPED,
                        "an earlier action did not complete successfully",
                    )
                )
                continue
            outcome = self._invoke(action)
            if outcome.ha_reachable is not None:
                ha_reachable = outcome.ha_reachable
            attempts.append(ActionAttempt(position, action, outcome.result, outcome.detail))
            if outcome.result is not ActionResult.ACCEPTED:
                stopped = True
        return DispatchReport(plan.name, tuple(attempts), ha_reachable)

    def throttle(
        self,
        plan: ActionPlan,
        *,
        audit_event_id: int | None,
        credential_fingerprint: str,
        at: datetime,
        detail: str = "global failure-action budget exhausted; not attempted",
    ) -> DispatchReport:
        """Record that a failure action was withheld by the global budget."""
        timestamp = ensure_utc(at)
        attempts = tuple(
            ActionAttempt(position, action, ActionResult.THROTTLED, detail)
            for position, action in enumerate(plan.actions, start=1)
        )
        try:
            dispatch_id = self._ledger.start(
                audit_event_id=audit_event_id,
                credential_fingerprint=credential_fingerprint,
                plan=plan,
                at=timestamp,
            )
            for attempt in attempts:
                self._ledger.finish_attempt(
                    dispatch_id,
                    attempt.position,
                    result=attempt.result,
                    detail=attempt.detail,
                    at=ensure_utc(utc_now()),
                )
            self._ledger.complete(dispatch_id, at=ensure_utc(utc_now()))
        except DispatchLedgerError:
            pass
        return DispatchReport(plan.name, attempts, None)

    def _invoke(self, action: Action) -> TriggerOutcome:
        try:
            if isinstance(action, AutomationAction):
                return self._client.trigger(action.automation)
            return TriggerOutcome(ActionResult.REJECTED, "unsupported action kind")
        except Exception as exc:
            # The request may already have reached Home Assistant. Never retry.
            logger.error(
                "action invocation raised action=%s error=%s",
                action.id,
                type(exc).__name__,
            )
            return TriggerOutcome(
                ActionResult.AMBIGUOUS,
                f"action invocation error ({type(exc).__name__}); not retried",
                False,
            )


class CooldownStore:
    """Persistent per-credential cooldown and in-flight dispatch claim.

    A claim is committed before credential redemption or action invocation.
    The same credential therefore cannot race another scan through the cooldown,
    and restarting the service does not clear an active cooldown.
    """

    def __init__(self, database: Database) -> None:
        self._database = database

    def claim(
        self,
        token_hash: str,
        *,
        now: datetime,
        cooldown_seconds: float,
        in_flight_seconds: float,
    ) -> str | None:
        current = ensure_utc(now).timestamp()
        cooldown_until = current + cooldown_seconds
        in_flight_until = current + max(in_flight_seconds, cooldown_seconds)
        claim_id = str(uuid.uuid4())
        try:
            with self._database.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    DELETE FROM scan_claims
                    WHERE cooldown_until <= ? AND in_flight_until <= ?
                    """,
                    (current, current),
                )
                row = conn.execute(
                    "SELECT cooldown_until, in_flight_until FROM scan_claims WHERE token_hash = ?",
                    (token_hash,),
                ).fetchone()
                if row is not None and (
                    float(row["cooldown_until"]) > current
                    or float(row["in_flight_until"]) > current
                ):
                    return None
                conn.execute(
                    """
                    INSERT INTO scan_claims (
                        token_hash, claim_id, claimed_at, cooldown_until, in_flight_until
                    ) VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(token_hash) DO UPDATE SET
                        claim_id = excluded.claim_id,
                        claimed_at = excluded.claimed_at,
                        cooldown_until = excluded.cooldown_until,
                        in_flight_until = excluded.in_flight_until
                    """,
                    (token_hash, claim_id, current, cooldown_until, in_flight_until),
                )
        except Exception as exc:
            logger.error("cooldown claim failed; suppressing dispatch: %s", type(exc).__name__)
            return None
        return claim_id

    def extend(
        self,
        token_hash: str,
        claim_id: str,
        *,
        now: datetime,
        cooldown_seconds: float,
    ) -> None:
        current = ensure_utc(now).timestamp()
        try:
            with self._database.transaction(immediate=True) as conn:
                row = conn.execute(
                    "SELECT cooldown_until, in_flight_until FROM scan_claims "
                    "WHERE token_hash = ? AND claim_id = ?",
                    (token_hash, claim_id),
                ).fetchone()
                if row is None:
                    return
                conn.execute(
                    """
                    UPDATE scan_claims
                    SET cooldown_until = ?, in_flight_until = ?
                    WHERE token_hash = ? AND claim_id = ?
                    """,
                    (
                        max(float(row["cooldown_until"]), current + cooldown_seconds),
                        max(float(row["in_flight_until"]), current),
                        token_hash,
                        claim_id,
                    ),
                )
        except Exception as exc:
            logger.error("could not extend cooldown claim: %s", type(exc).__name__)

    def finish(self, token_hash: str, claim_id: str) -> None:
        try:
            with self._database.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE scan_claims SET in_flight_until = 0 "
                    "WHERE token_hash = ? AND claim_id = ?",
                    (token_hash, claim_id),
                )
        except Exception as exc:
            logger.error("could not release cooldown claim: %s", type(exc).__name__)


class FailureActionBudget:
    """Persistent global limit on failure-action invocations per time window.

    Per-credential cooldowns stop repeated scans of one code. This budget bounds
    the total number of automation triggers a stream of unique, valid-looking
    fake credentials can cause. Window state is committed before dispatch and
    survives service restart.
    """

    def __init__(self, database: Database) -> None:
        self._database = database

    def consume(
        self,
        *,
        cost: int,
        limit: int,
        window_seconds: float,
        now: datetime,
    ) -> bool:
        if cost < 1 or limit < 1 or window_seconds <= 0:
            return False
        current = ensure_utc(now).timestamp()
        try:
            with self._database.transaction(immediate=True) as conn:
                row = conn.execute(
                    "SELECT window_started_at, used FROM failure_action_budget WHERE id = 1"
                ).fetchone()
                if row is None or current - float(row["window_started_at"]) >= window_seconds:
                    started, used = current, 0
                else:
                    started, used = float(row["window_started_at"]), int(row["used"])
                if used + cost > limit:
                    conn.execute(
                        """
                        INSERT INTO failure_action_budget (id, window_started_at, used)
                        VALUES (1, ?, ?)
                        ON CONFLICT(id) DO UPDATE SET
                            window_started_at = excluded.window_started_at,
                            used = excluded.used
                        """,
                        (started, used),
                    )
                    return False
                used += cost
                conn.execute(
                    """
                    INSERT INTO failure_action_budget (id, window_started_at, used)
                    VALUES (1, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        window_started_at = excluded.window_started_at,
                        used = excluded.used
                    """,
                    (started, used),
                )
                return True
        except Exception as exc:
            logger.error(
                "failure-action budget unavailable; suppressing dispatch error=%s",
                type(exc).__name__,
            )
            return False
