"""Scan evaluation and configured action dispatch orchestration."""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime

from schimudtaccess.action_dispatch import (
    ActionDispatcher,
    ActionResult,
    CooldownStore,
    DispatchReport,
    FailureActionBudget,
)
from schimudtaccess.actions import ActionPlan, ActionSetStore, ActionStoreError
from schimudtaccess.config import Settings
from schimudtaccess.credentials import (
    AuditEvent,
    Credential,
    CredentialEngine,
    CredentialStoreError,
    DenialReason,
)
from schimudtaccess.events import AccessEvent, ActionEvent, GenericQrEvent
from schimudtaccess.publisher import NullPublisher, Publisher
from schimudtaccess.runtime import RuntimeState
from schimudtaccess.scanner.detector import CredentialCandidate, GenericQrCandidate
from schimudtaccess.timeutils import ensure_utc, utc_now

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class AccessOutcome:
    """Result of one scanner candidate.

    ``suppressed`` means the credential was within its cooldown (or another
    in-flight scan held the claim), so no validation use, failure action or
    audit denial was recorded by this scan.
    """

    authorised: bool
    reason: DenialReason | None
    audit_event_id: int | None
    action_set: str | None = None
    action_result: str | None = None
    suppressed: bool = False
    dispatch: DispatchReport | None = None


@dataclass(frozen=True, slots=True)
class GenericQrOutcome:
    """Result of one unrelated/generic QR detection.

    Generic QR content is never retained or executed. A configured
    notification action set may be triggered once under the same cooldown
    and global failure-action budget as failure actions.
    """

    action_set: str | None = None
    action_result: str | None = None
    suppressed: bool = False
    dispatch: DispatchReport | None = None


class AccessController:
    """Evaluates scans and dispatches configured actions at most once."""

    def __init__(
        self,
        *,
        settings: Settings,
        engine: CredentialEngine,
        action_store: ActionSetStore,
        dispatcher: ActionDispatcher,
        cooldowns: CooldownStore,
        failure_budget: FailureActionBudget,
        runtime: RuntimeState,
        publisher: Publisher | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self._settings = settings
        self._engine = engine
        self._actions = action_store
        self._dispatcher = dispatcher
        self._cooldowns = cooldowns
        self._failure_budget = failure_budget
        self._runtime = runtime
        self._publisher: Publisher = publisher if publisher is not None else NullPublisher()
        self._clock = clock
        self._dry_run = settings.dry_run
        self._in_flight_seconds = settings.dispatch_in_flight_seconds

    def handle_candidate(
        self, candidate: CredentialCandidate, *, stop_event: threading.Event | None = None
    ) -> AccessOutcome:
        stopped = stop_event is not None and stop_event.is_set()
        if stopped:
            return AccessOutcome(False, None, None)
        now = ensure_utc(self._clock())
        fingerprint = candidate.fingerprint

        if self._dry_run:
            return self._handle_dry_run(candidate, now)

        try:
            decision = self._engine.evaluate(candidate.token_hash, at=now)
        except Exception as exc:
            logger.error(
                "credential evaluation failed; failing closed fingerprint=%s error=%s",
                fingerprint,
                type(exc).__name__,
            )
            reason = DenialReason.ENGINE_UNAVAILABLE
            self._runtime.set_service_healthy(False)
            self._publish_simple_event(now, None, None, False, reason, None)
            return AccessOutcome(False, reason, None)

        if decision.reason is DenialReason.ENGINE_UNAVAILABLE:
            self._runtime.set_service_healthy(False)
            self._publish_simple_event(now, None, None, False, decision.reason, None)
            return AccessOutcome(False, decision.reason, None)

        if not decision.authorised:
            reason = decision.reason or DenialReason.UNKNOWN_CREDENTIAL
            return self._deny(
                candidate,
                reason,
                credential=decision.credential,
                failure_plan=self._failure_plan(reason),
                now=now,
                stop=stopped,
            )

        credential = decision.credential
        if credential is None:  # pragma: no cover - engine invariant
            return self._deny(
                candidate,
                DenialReason.ACTION_SET_UNAVAILABLE,
                credential=None,
                failure_plan=self._failure_plan(DenialReason.ACTION_SET_UNAVAILABLE),
                now=now,
                stop=stopped,
            )
        plan = self._actions.resolve_plan(credential.action_set_id)
        if plan is None and credential.action_set_id is None:
            plan = self._good_qr_plan()
        if plan is None:
            reason = DenialReason.ACTION_SET_UNAVAILABLE
            logger.warning(
                "authorised credential has no available action set fingerprint=%s action_set=%s",
                fingerprint,
                credential.action_set_id,
            )
            return self._deny(
                candidate,
                reason,
                credential=credential,
                failure_plan=self._failure_plan(reason),
                now=now,
                stop=stopped,
            )

        claim_id = self._claim(candidate.token_hash, now, plan)
        if claim_id is None:
            return self._suppressed(candidate)
        try:
            redemption = self._engine.redeem(
                candidate.token_hash,
                at=now,
                cancelled=(stop_event.is_set if stop_event is not None else None),
            )
            if not redemption.decision.authorised:
                if redemption.decision.reason is None:
                    return AccessOutcome(False, None, None, plan.name)
                reason = redemption.decision.reason
                failure_plan = self._failure_plan(reason)
                if failure_plan is not None:
                    self._cooldowns.extend(
                        candidate.token_hash,
                        claim_id,
                        now=now,
                        cooldown_seconds=failure_plan.cooldown_seconds,
                    )
                audit = None
                audit_id = redemption.audit_event_id
                if audit_id is None:
                    audit = self._record_denial(
                        candidate.token_hash,
                        reason,
                        credential=redemption.decision.credential,
                        at=now,
                    )
                    audit_id = audit.id if audit is not None else None
                self._runtime.record_denied(now)
                if reason is DenialReason.ENGINE_UNAVAILABLE:
                    self._runtime.set_service_healthy(False)
                else:
                    self._runtime.set_service_healthy(True)
                report = self._run_failure_dispatch(
                    failure_plan,
                    audit_event_id=audit_id,
                    fingerprint=fingerprint,
                    now=now,
                    stopped=stopped,
                )
                self._publish_decision_event(
                    audit=audit,
                    audit_event_id=audit_id,
                    timestamp=now,
                    credential=redemption.decision.credential,
                    authorised=False,
                    reason=reason,
                    report=report,
                )
                return AccessOutcome(
                    False,
                    reason,
                    audit_id,
                    failure_plan.name if failure_plan is not None else None,
                    report.result.value if report is not None else None,
                    dispatch=report,
                )

            redeemed = redemption.decision.credential
            audit_id = redemption.audit_event_id
            self._runtime.set_service_healthy(True)
            self._runtime.record_authorised(now)
            report = self._run_dispatch(
                plan,
                audit_event_id=audit_id,
                fingerprint=fingerprint,
                now=now,
                stopped=stopped,
            )
            self._publish_decision_event(
                audit_event_id=audit_id,
                timestamp=now,
                credential=redeemed,
                authorised=True,
                reason=None,
                report=report,
            )
            if report is not None and report.result is not ActionResult.ACCEPTED:
                logger.error(
                    "action dispatch did not complete fingerprint=%s set=%s result=%s",
                    fingerprint,
                    plan.name,
                    report.result.value,
                )
            return AccessOutcome(
                True,
                None,
                audit_id,
                plan.name,
                report.result.value if report is not None else None,
                dispatch=report,
            )
        finally:
            self._cooldowns.finish(candidate.token_hash, claim_id)

    def handle_generic_qr(
        self, candidate: GenericQrCandidate, *, stop_event: threading.Event | None = None
    ) -> GenericQrOutcome:
        stopped = stop_event is not None and stop_event.is_set()
        if stopped:
            return GenericQrOutcome()
        now = ensure_utc(self._clock())
        fingerprint = candidate.fingerprint
        if self._dry_run:
            logger.info(
                "dry-run generic QR detected fingerprint=%s (no notification dispatched)",
                fingerprint,
            )
            return GenericQrOutcome()

        plan = self._generic_qr_plan()
        report: DispatchReport | None = None
        if plan is not None:
            claim_id = self._claim(candidate.content_hash, now, plan)
            if claim_id is None:
                logger.info(
                    "generic QR notification suppressed by cooldown or in-flight claim "
                    "fingerprint=%s",
                    fingerprint,
                )
                return GenericQrOutcome(suppressed=True)
            try:
                report = self._run_failure_dispatch(
                    plan,
                    audit_event_id=None,
                    fingerprint=fingerprint,
                    now=now,
                    stopped=stopped,
                )
            finally:
                self._cooldowns.finish(candidate.content_hash, claim_id)

        self._publish_generic_qr_event(timestamp=now, fingerprint=fingerprint, report=report)
        logger.info(
            "generic QR detected fingerprint=%s action_result=%s",
            fingerprint,
            report.result.value if report is not None else None,
        )
        return GenericQrOutcome(
            action_set=report.action_set if report is not None else None,
            action_result=report.result.value if report is not None else None,
            dispatch=report,
        )

    def _good_qr_plan(self) -> ActionPlan | None:
        try:
            return self._actions.good_qr_plan()
        except ActionStoreError:
            logger.exception("default good QR action lookup failed; failing closed")
            return None

    def _generic_qr_plan(self) -> ActionPlan | None:
        try:
            return self._actions.generic_qr_plan()
        except ActionStoreError:
            logger.exception("generic QR notification lookup failed; no action dispatched")
            return None

    def _publish_generic_qr_event(
        self,
        *,
        timestamp: datetime,
        fingerprint: str,
        report: DispatchReport | None,
    ) -> None:
        event = GenericQrEvent(
            timestamp=timestamp,
            qr_fingerprint=fingerprint,
            action_set=report.action_set if report is not None else None,
            action_result=report.result.value if report is not None else None,
            action_results=(
                tuple(
                    ActionEvent(attempt.action.id, attempt.result.value, attempt.detail)
                    for attempt in report.attempts
                )
                if report is not None
                else ()
            ),
        )
        try:
            self._publisher.publish_generic_qr_event(event)
            self._publisher.publish_snapshot(self._runtime.snapshot())
        except Exception as exc:
            logger.error("generic QR event publish failed: %s", type(exc).__name__)

    def _handle_dry_run(self, candidate: CredentialCandidate, now: datetime) -> AccessOutcome:
        fingerprint = candidate.fingerprint
        try:
            decision = self._engine.evaluate(candidate.token_hash, at=now)
        except Exception as exc:
            logger.warning(
                "dry-run credential evaluation failed fingerprint=%s error=%s",
                fingerprint,
                type(exc).__name__,
            )
            return AccessOutcome(False, DenialReason.ENGINE_UNAVAILABLE, None)
        if decision.authorised:
            logger.info(
                "dry-run credential fingerprint=%s decision=authorised (no action dispatched)",
                fingerprint,
            )
        else:
            logger.info(
                "dry-run credential fingerprint=%s decision=denied reason=%s "
                "(no action dispatched)",
                fingerprint,
                decision.reason.value if decision.reason else "unknown",
            )
        return AccessOutcome(decision.authorised, decision.reason, None)

    def _deny(
        self,
        candidate: CredentialCandidate,
        reason: DenialReason,
        *,
        credential: Credential | None,
        failure_plan: ActionPlan | None,
        now: datetime,
        stop: bool,
    ) -> AccessOutcome:
        claim_id: str | None = None
        if failure_plan is not None:
            claim_id = self._claim(candidate.token_hash, now, failure_plan)
            if claim_id is None:
                return self._suppressed(candidate)
        try:
            audit = self._record_denial(candidate.token_hash, reason, credential=credential, at=now)
            audit_id = audit.id if audit is not None else None
            self._runtime.record_denied(now)
            report: DispatchReport | None = None
            if failure_plan is not None and audit_id is None:
                logger.error(
                    "failure action not dispatched because the denial could not be audited "
                    "fingerprint=%s",
                    candidate.fingerprint,
                )
            else:
                report = self._run_failure_dispatch(
                    failure_plan,
                    audit_event_id=audit_id,
                    fingerprint=candidate.fingerprint,
                    now=now,
                    stopped=stop,
                )
            self._publish_decision_event(
                audit=audit,
                audit_event_id=audit_id,
                timestamp=now,
                credential=credential,
                authorised=False,
                reason=reason,
                report=report,
            )
            logger.info(
                "access denied fingerprint=%s reason=%s action_result=%s",
                candidate.fingerprint,
                reason.value,
                report.result.value if report is not None else None,
            )
            return AccessOutcome(
                False,
                reason,
                audit_id,
                failure_plan.name if failure_plan is not None else None,
                report.result.value if report is not None else None,
                dispatch=report,
            )
        finally:
            if claim_id is not None:
                self._cooldowns.finish(candidate.token_hash, claim_id)

    def _failure_plan(self, reason: DenialReason) -> ActionPlan | None:
        try:
            return self._actions.failure_plan(reason)
        except ActionStoreError:
            logger.exception("failure action lookup failed; no failure action dispatched")
            return None

    def _claim(self, token_hash: str, now: datetime, plan: ActionPlan) -> str | None:
        # httpx applies its timeout per operation. Keep the claim alive for a
        # conservative worst case so a slow multi-action dispatch cannot be
        # claimed concurrently when the configured cooldown is short.
        expected_lease = len(plan.actions) * self._settings.ha_timeout_seconds * 4 + 2
        return self._cooldowns.claim(
            token_hash,
            now=now,
            cooldown_seconds=plan.cooldown_seconds,
            in_flight_seconds=max(self._in_flight_seconds, expected_lease),
        )

    def _suppressed(self, candidate: CredentialCandidate) -> AccessOutcome:
        logger.info(
            "scan suppressed by cooldown or in-flight claim fingerprint=%s",
            candidate.fingerprint,
        )
        return AccessOutcome(False, None, None, suppressed=True)

    def _run_failure_dispatch(
        self,
        plan: ActionPlan | None,
        *,
        audit_event_id: int | None,
        fingerprint: str,
        now: datetime,
        stopped: bool,
    ) -> DispatchReport | None:
        if plan is None or stopped:
            return self._run_dispatch(
                plan,
                audit_event_id=audit_event_id,
                fingerprint=fingerprint,
                now=now,
                stopped=stopped,
            )
        try:
            policy = self._actions.dispatch_policy()
        except ActionStoreError:
            logger.exception(
                "failure-action policy unavailable; suppressing dispatch fingerprint=%s",
                fingerprint,
            )
            report = self._dispatcher.throttle(
                plan,
                audit_event_id=audit_event_id,
                credential_fingerprint=fingerprint,
                at=now,
                detail="failure-action policy unavailable; not attempted",
            )
            self._runtime.record_action(ensure_utc(self._clock()), report.result.value)
            return report
        allowed = self._failure_budget.consume(
            cost=len(plan.actions),
            limit=policy.failure_action_max_invocations,
            window_seconds=policy.failure_action_window_seconds,
            now=now,
        )
        if not allowed:
            logger.warning(
                "failure action throttled by global budget fingerprint=%s action_set=%s "
                "invocations=%d limit=%d window_seconds=%g",
                fingerprint,
                plan.name,
                len(plan.actions),
                policy.failure_action_max_invocations,
                policy.failure_action_window_seconds,
            )
            report = self._dispatcher.throttle(
                plan,
                audit_event_id=audit_event_id,
                credential_fingerprint=fingerprint,
                at=now,
            )
            self._runtime.record_action(ensure_utc(self._clock()), report.result.value)
            return report
        return self._run_dispatch(
            plan,
            audit_event_id=audit_event_id,
            fingerprint=fingerprint,
            now=now,
            stopped=stopped,
        )

    def _run_dispatch(
        self,
        plan: ActionPlan | None,
        *,
        audit_event_id: int | None,
        fingerprint: str,
        now: datetime,
        stopped: bool,
    ) -> DispatchReport | None:
        if plan is None or stopped:
            if plan is not None and stopped:
                self._runtime.record_action(now, ActionResult.SKIPPED.value)
            return None
        report = self._dispatcher.dispatch(
            plan,
            audit_event_id=audit_event_id,
            credential_fingerprint=fingerprint,
            at=now,
        )
        self._runtime.record_action(ensure_utc(self._clock()), report.result.value)
        if report.ha_reachable is not None:
            self._runtime.set_ha_connected(report.ha_reachable)
        return report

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

    def _publish_simple_event(
        self,
        timestamp: datetime,
        credential: Credential | None,
        credential_name: str | None,
        authorised: bool,
        reason: DenialReason | None,
        report: DispatchReport | None,
    ) -> None:
        self._publish_decision_event(
            audit=None,
            audit_event_id=None,
            timestamp=timestamp,
            credential=credential,
            credential_name=credential_name,
            authorised=authorised,
            reason=reason,
            report=report,
        )

    def _publish_decision_event(
        self,
        *,
        audit: AuditEvent | None = None,
        audit_event_id: int | None = None,
        timestamp: datetime,
        credential: Credential | None,
        authorised: bool,
        reason: DenialReason | None,
        report: DispatchReport | None,
        credential_name: str | None = None,
    ) -> None:
        resolved_audit_id = (
            audit_event_id
            if audit_event_id is not None
            else (audit.id if audit is not None else None)
        )
        name = credential.name if credential is not None else credential_name
        event = AccessEvent(
            audit_event_id=resolved_audit_id,
            timestamp=timestamp,
            credential_id=credential.id if credential is not None else None,
            credential_name=name,
            authorised=authorised,
            denial_reason=reason.value if reason is not None else None,
            action_set=report.action_set if report is not None else None,
            action_result=report.result.value if report is not None else None,
            action_results=(
                tuple(
                    ActionEvent(attempt.action.id, attempt.result.value, attempt.detail)
                    for attempt in report.attempts
                )
                if report is not None
                else ()
            ),
        )
        try:
            self._publisher.publish_access_event(event)
            self._publisher.publish_snapshot(self._runtime.snapshot())
        except Exception as exc:
            logger.error("access event publish failed: %s", type(exc).__name__)
