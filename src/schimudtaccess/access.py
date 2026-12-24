"""Access control orchestration: validate, check safety, redeem, command gate."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from schimudtaccess.config import Settings
from schimudtaccess.credentials import (
    AuditEvent,
    Credential,
    CredentialEngine,
    CredentialStoreError,
    DenialReason,
    GateCommandResult,
)
from schimudtaccess.events import AccessEvent
from schimudtaccess.gate import GateCommandOutcome, GateController, GateState, GateStatus
from schimudtaccess.publisher import NullPublisher, Publisher
from schimudtaccess.runtime import RuntimeState
from schimudtaccess.scanner.detector import CredentialCandidate
from schimudtaccess.timeutils import ensure_utc, utc_now

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AccessOutcome:
    authorised: bool
    reason: DenialReason | None
    audit_event_id: int | None
    gate_command_result: str | None
    gate_confirmed: bool


class AccessController:
    """Turns scanner candidates into audited gate decisions.

    In dry-run mode only a non-mutating evaluation is logged. In active mode
    the order is: validate (read-only), check gate state, atomically reserve
    usage, issue one explicit open command, then attempt physical confirmation
    asynchronously. Gate commands are never retried or queued.
    """

    def __init__(
        self,
        *,
        settings: Settings,
        engine: CredentialEngine,
        gate_controller: GateController,
        runtime: RuntimeState,
        publisher: Publisher | None = None,
        clock: Callable[[], datetime] = utc_now,
        start_confirmation_threads: bool = True,
    ) -> None:
        self._settings = settings
        self._engine = engine
        self._gate = gate_controller
        self._runtime = runtime
        self._publisher: Publisher = publisher if publisher is not None else NullPublisher()
        self._clock = clock
        self._access_point = settings.access_point
        self._dry_run = settings.dry_run
        self._start_confirmation_threads = start_confirmation_threads
        self._stop = threading.Event()
        self._threads_lock = threading.Lock()
        self._confirmation_threads: set[threading.Thread] = set()

    def close(self) -> None:
        self._stop.set()
        with self._threads_lock:
            threads = list(self._confirmation_threads)
        for thread in threads:
            thread.join(timeout=1.5)

    def wait_for_confirmations(self, timeout: float = 5.0) -> bool:
        """Wait for pending confirmation polls; useful for shutdown and tests."""
        deadline = time.monotonic() + timeout
        while True:
            with self._threads_lock:
                threads = [thread for thread in self._confirmation_threads if thread.is_alive()]
            if not threads:
                return True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            for thread in threads:
                thread.join(timeout=min(0.1, remaining))

    def handle_candidate(
        self, candidate: CredentialCandidate, *, stop_event: threading.Event | None = None
    ) -> AccessOutcome:
        if stop_event is not None and stop_event.is_set():
            return AccessOutcome(False, None, None, None, False)
        now = ensure_utc(self._clock())
        fingerprint = candidate.fingerprint
        if self._dry_run:
            try:
                decision = self._engine.evaluate(candidate.token_hash, self._access_point, at=now)
            except Exception as exc:
                logger.warning(
                    "dry-run credential evaluation failed fingerprint=%s error=%s",
                    fingerprint,
                    type(exc).__name__,
                )
                return AccessOutcome(False, DenialReason.ENGINE_UNAVAILABLE, None, None, False)
            if decision.authorised:
                logger.info(
                    "dry-run credential fingerprint=%s decision=authorised (no gate action)",
                    fingerprint,
                )
            else:
                logger.info(
                    "dry-run credential fingerprint=%s decision=denied reason=%s (no gate action)",
                    fingerprint,
                    decision.reason.value if decision.reason else "unknown",
                )
            return AccessOutcome(
                decision.authorised,
                decision.reason,
                None,
                None,
                False,
            )

        try:
            decision = self._engine.evaluate(candidate.token_hash, self._access_point, at=now)
        except Exception as exc:
            logger.error(
                "credential evaluation failed; failing closed fingerprint=%s error=%s",
                fingerprint,
                type(exc).__name__,
            )
            self._runtime.set_service_healthy(False)
            event = AccessEvent(
                audit_event_id=None,
                timestamp=now,
                credential_id=None,
                credential_name=None,
                access_point=self._access_point,
                authorised=False,
                denial_reason=DenialReason.ENGINE_UNAVAILABLE.value,
                gate_command_result=None,
                gate_confirmed_at=None,
            )
            self._publish_event(event)
            return AccessOutcome(False, DenialReason.ENGINE_UNAVAILABLE, None, None, False)

        if not decision.authorised:
            reason = decision.reason or DenialReason.UNKNOWN_CREDENTIAL
            audit = self._record_denial(
                candidate.token_hash,
                reason,
                credential=decision.credential,
                at=now,
            )
            self._runtime.record_denied(now)
            self._publish_decision_event(
                audit=audit,
                timestamp=now,
                credential=decision.credential,
                authorised=False,
                reason=reason,
                command_result=None,
                confirmed_at=None,
            )
            logger.info(
                "access denied fingerprint=%s reason=%s",
                fingerprint,
                reason.value,
            )
            return AccessOutcome(False, reason, audit.id if audit else None, None, False)

        gate_status = self._read_gate_state()
        if stop_event is not None and stop_event.is_set():
            return AccessOutcome(False, None, None, None, False)
        if gate_status.state is not GateState.CLOSED:
            reason = {
                GateState.OPEN: DenialReason.GATE_NOT_CLOSED,
                GateState.MOVING: DenialReason.GATE_NOT_CLOSED,
                GateState.UNKNOWN: DenialReason.GATE_STATE_UNKNOWN,
                GateState.UNAVAILABLE: DenialReason.GATE_STATE_UNAVAILABLE,
            }[gate_status.state]
            audit = self._record_denial(
                candidate.token_hash,
                reason,
                credential=decision.credential,
                at=now,
            )
            self._runtime.record_denied(now)
            self._publish_decision_event(
                audit=audit,
                timestamp=now,
                credential=decision.credential,
                authorised=False,
                reason=reason,
                command_result=None,
                confirmed_at=None,
            )
            logger.warning(
                "access denied fingerprint=%s reason=%s gate_state=%s",
                fingerprint,
                reason.value,
                gate_status.state.value,
            )
            return AccessOutcome(False, reason, audit.id if audit else None, None, False)

        redemption = self._engine.redeem(
            candidate.token_hash,
            self._access_point,
            cancelled=stop_event.is_set if stop_event is not None else None,
        )
        if not redemption.decision.authorised:
            if redemption.decision.reason is None:
                return AccessOutcome(False, None, None, None, False)
            reason = redemption.decision.reason
            audit_id = redemption.audit_event_id
            if audit_id is None:
                audit = self._record_denial(
                    candidate.token_hash,
                    reason,
                    credential=redemption.decision.credential,
                    at=now,
                )
                audit_id = audit.id if audit else None
            self._runtime.record_denied(now)
            if reason is DenialReason.ENGINE_UNAVAILABLE:
                self._runtime.set_service_healthy(False)
            elif audit_id is not None:
                self._runtime.set_service_healthy(True)
            self._publish_decision_event(
                audit=None,
                audit_event_id=audit_id,
                timestamp=now,
                credential=redemption.decision.credential,
                authorised=False,
                reason=reason,
                command_result=None,
                confirmed_at=None,
            )
            logger.warning(
                "access denied at redemption fingerprint=%s reason=%s",
                fingerprint,
                reason.value,
            )
            return AccessOutcome(False, reason, audit_id, None, False)

        credential = redemption.decision.credential
        audit_id = redemption.audit_event_id
        self._runtime.set_service_healthy(True)
        self._runtime.record_authorised(now)
        if stop_event is not None and stop_event.is_set():
            outcome = GateCommandOutcome(
                GateCommandResult.CANCELLED, "scanner disabled before command submission"
            )
        else:
            outcome = self._issue_open_command()
        command_result = outcome.result.value
        if outcome.result not in {GateCommandResult.SUBMITTED, GateCommandResult.CANCELLED}:
            logger.error(
                "gate command did not submit fingerprint=%s result=%s detail=%s",
                fingerprint,
                command_result,
                outcome.detail,
            )
        if audit_id is not None:
            self._update_gate_outcome(audit_id, command_result=outcome.result)
        confirmed_at: datetime | None = None
        if outcome.result is GateCommandResult.SUBMITTED:
            immediate_status = self._read_gate_state()
            if immediate_status.state is GateState.OPEN:
                confirmed_at = ensure_utc(self._clock())
                self._record_gate_confirmation(audit_id, credential, now, confirmed_at)
            elif audit_id is not None and not self._stop.is_set():
                self._start_confirmation_poll(
                    audit_id=audit_id,
                    credential=credential,
                    decision_time=now,
                )
        self._publish_decision_event(
            audit=None,
            audit_event_id=audit_id,
            timestamp=now,
            credential=credential,
            authorised=True,
            reason=None,
            command_result=command_result,
            confirmed_at=confirmed_at,
        )
        logger.info(
            "access authorised fingerprint=%s gate_command_result=%s confirmed=%s",
            fingerprint,
            command_result,
            confirmed_at is not None,
        )
        return AccessOutcome(
            authorised=True,
            reason=None,
            audit_event_id=audit_id,
            gate_command_result=command_result,
            gate_confirmed=confirmed_at is not None,
        )

    def _read_gate_state(self) -> GateStatus:
        try:
            status = self._gate.get_state()
        except Exception as exc:
            logger.error("gate state check failed: %s", type(exc).__name__)
            self._runtime.set_ha_connected(False)
            return GateStatus(
                GateState.UNAVAILABLE,
                ensure_utc(self._clock()),
                f"gate state check failed ({type(exc).__name__})",
            )
        self._runtime.set_ha_connected(status.state is not GateState.UNAVAILABLE)
        return status

    def _issue_open_command(self) -> GateCommandOutcome:
        try:
            return self._gate.open_gate()
        except Exception as exc:
            # The request may have reached the gate adapter before failing, so
            # treat it as ambiguous and never retry automatically.
            logger.error("gate open command raised: %s", type(exc).__name__)
            return GateCommandOutcome(
                GateCommandResult.AMBIGUOUS,
                f"gate open command error ({type(exc).__name__}); not retried",
            )

    def _start_confirmation_poll(
        self,
        *,
        audit_id: int,
        credential: Credential | None,
        decision_time: datetime,
    ) -> None:
        if not self._start_confirmation_threads:
            return
        thread = threading.Thread(
            target=self._confirmation_loop,
            kwargs={
                "audit_id": audit_id,
                "credential": credential,
                "decision_time": decision_time,
            },
            name="gate-confirmation",
            daemon=True,
        )
        with self._threads_lock:
            self._confirmation_threads.add(thread)
        thread.start()

    def _confirmation_loop(
        self,
        *,
        audit_id: int,
        credential: Credential | None,
        decision_time: datetime,
    ) -> None:
        poll_seconds = self._settings.gate_confirmation_poll_seconds
        deadline = time.monotonic() + self._settings.gate_confirmation_timeout_seconds
        try:
            while not self._stop.is_set() and time.monotonic() < deadline:
                if self._stop.wait(poll_seconds):
                    return
                status = self._read_gate_state()
                if status.state is GateState.OPEN:
                    confirmed_at = ensure_utc(self._clock())
                    self._record_gate_confirmation(
                        audit_id, credential, decision_time, confirmed_at
                    )
                    return
        finally:
            current = threading.current_thread()
            with self._threads_lock:
                self._confirmation_threads.discard(current)

    def _record_gate_confirmation(
        self,
        audit_id: int | None,
        credential: Credential | None,
        decision_time: datetime,
        confirmed_at: datetime,
    ) -> None:
        if audit_id is not None:
            self._update_gate_outcome(audit_id, confirmed_at=confirmed_at)
        self._runtime.record_gate_confirmed(confirmed_at)
        event = AccessEvent(
            audit_event_id=audit_id,
            timestamp=decision_time,
            credential_id=credential.id if credential is not None else None,
            credential_name=credential.name if credential is not None else None,
            access_point=self._access_point,
            authorised=True,
            denial_reason=None,
            gate_command_result=GateCommandResult.SUBMITTED.value,
            gate_confirmed_at=confirmed_at,
            gate_confirmation=True,
        )
        try:
            self._publisher.publish_gate_confirmation(event)
            self._publisher.publish_snapshot(self._runtime.snapshot())
        except Exception as exc:
            logger.error("gate confirmation publish failed: %s", type(exc).__name__)

    def _update_gate_outcome(
        self,
        audit_id: int,
        *,
        command_result: GateCommandResult | None = None,
        confirmed_at: datetime | None = None,
    ) -> None:
        try:
            self._engine.update_gate_outcome(
                audit_id,
                command_result=command_result,
                confirmed_at=confirmed_at,
            )
        except CredentialStoreError:
            self._runtime.set_service_healthy(False)
            logger.exception("could not update gate outcome in audit log")
        else:
            self._runtime.set_service_healthy(True)

    def _record_denial(
        self,
        token_hash: str,
        reason: DenialReason,
        *,
        credential: Credential | None,
        at: datetime,
    ) -> AuditEvent | None:
        try:
            event = self._engine.record_denial(
                token_hash,
                self._access_point,
                reason,
                at=at,
                credential=credential,
            )
        except CredentialStoreError:
            self._runtime.set_service_healthy(False)
            logger.exception("could not record denied access in audit log")
            return None
        self._runtime.set_service_healthy(True)
        return event

    def _publish_event(self, event: AccessEvent) -> None:
        try:
            self._publisher.publish_access_event(event)
            self._publisher.publish_snapshot(self._runtime.snapshot())
        except Exception as exc:
            logger.error("access event publish failed: %s", type(exc).__name__)

    def _publish_decision_event(
        self,
        *,
        audit: AuditEvent | None = None,
        audit_event_id: int | None = None,
        timestamp: datetime,
        credential: Credential | None,
        authorised: bool,
        reason: DenialReason | None,
        command_result: str | None,
        confirmed_at: datetime | None,
    ) -> None:
        event = AccessEvent(
            audit_event_id=(
                audit_event_id
                if audit_event_id is not None
                else (audit.id if audit is not None else None)
            ),
            timestamp=timestamp,
            credential_id=credential.id if credential is not None else None,
            credential_name=credential.name if credential is not None else None,
            access_point=self._access_point,
            authorised=authorised,
            denial_reason=reason.value if reason is not None else None,
            gate_command_result=command_result,
            gate_confirmed_at=confirmed_at,
            gate_confirmation=confirmed_at is not None,
        )
        self._publish_event(event)
