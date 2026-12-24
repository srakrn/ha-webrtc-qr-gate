from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from schimudtaccess.access import AccessController
from schimudtaccess.action_dispatch import (
    ActionDispatcher,
    ActionResult,
    CooldownStore,
    DispatchLedger,
    FailureActionBudget,
    TriggerOutcome,
)
from schimudtaccess.actions import ActionSetStore
from schimudtaccess.config import Settings
from schimudtaccess.credentials import CredentialEngine, CredentialType, DenialReason, token_hash
from schimudtaccess.db import Database
from schimudtaccess.events import AccessEvent, GenericQrEvent
from schimudtaccess.runtime import RuntimeState
from schimudtaccess.scanner.detector import CredentialCandidate, GenericQrCandidate

T0 = datetime(2026, 12, 23, 9, 0, tzinfo=UTC)


class FixedClock:
    def __init__(self, value: datetime = T0) -> None:
        self.value = value

    def __call__(self) -> datetime:
        return self.value


class FakeClient:
    def __init__(self, results: list[ActionResult] | None = None) -> None:
        self.calls: list[str] = []
        self.results = list(results or [])

    def trigger(self, automation: str) -> TriggerOutcome:
        self.calls.append(automation)
        result = self.results.pop(0) if self.results else ActionResult.ACCEPTED
        if result is ActionResult.ACCEPTED:
            return TriggerOutcome(result, "trigger accepted", True)
        if result is ActionResult.REJECTED:
            return TriggerOutcome(result, "HTTP 400", True)
        return TriggerOutcome(result, "timeout; not retried", False)


class RecordingPublisher:
    def __init__(self) -> None:
        self.events: list[AccessEvent] = []
        self.generic_qr_events: list[GenericQrEvent] = []
        self.snapshots: list[Any] = []

    def publish_snapshot(self, snapshot: Any) -> None:
        self.snapshots.append(snapshot)

    def publish_access_event(self, event: AccessEvent) -> None:
        self.events.append(event)

    def publish_generic_qr_event(self, event: GenericQrEvent) -> None:
        self.generic_qr_events.append(event)

    def close(self) -> None:
        return None


class Harness:
    def __init__(
        self,
        tmp_path: Path,
        *,
        cooldown: float = 30,
        client: FakeClient | None = None,
        settings: Settings | None = None,
        failure_max: int = 10,
        failure_window: float = 60.0,
    ) -> None:
        self.settings = settings or Settings(
            _env_file=None,
            dry_run=False,
            dispatch_in_flight_seconds=30,
        )
        self.clock = FixedClock()
        self.database = Database(tmp_path / "state.db")
        self.database.migrate()
        self.engine = CredentialEngine(
            self.database, timezone=self.settings.timezone, clock=self.clock
        )
        self.store = ActionSetStore(self.database, clock=self.clock)
        self.entry = self.store.create_set(
            name="Carport entry",
            cooldown_seconds=cooldown,
            automations=["automation.announce_visitor", "automation.open_carport"],
        )
        self.store.update_dispatch_policy(
            max_invocations=failure_max, window_seconds=failure_window
        )
        self.unmatched = self.store.create_set(
            name="Unmatched scan",
            cooldown_seconds=60,
            automations=["automation.announce_unknown_pass"],
        )
        self.store.set_failure_binding(DenialReason.UNKNOWN_CREDENTIAL, self.unmatched.id)
        self.store.set_failure_binding(DenialReason.EXPIRED, self.unmatched.id)
        self.client = client or FakeClient()
        self.runtime = RuntimeState(clock=self.clock)
        self.publisher = RecordingPublisher()
        self.controller = self._controller()

    def _controller(self) -> AccessController:
        return AccessController(
            settings=self.settings,
            engine=self.engine,
            action_store=self.store,
            dispatcher=ActionDispatcher(client=self.client, ledger=DispatchLedger(self.database)),
            cooldowns=CooldownStore(self.database),
            failure_budget=FailureActionBudget(self.database),
            runtime=self.runtime,
            publisher=self.publisher,
            clock=self.clock,
        )

    def restart_and_build(self) -> AccessController:
        self.runtime = RuntimeState(clock=self.clock)
        self.publisher = RecordingPublisher()
        self.controller = self._controller()
        return self.controller

    def credential(
        self,
        *,
        action_set_id: str | None = None,
        use_default_set: bool = True,
        credential_type: CredentialType | str = CredentialType.PERMANENT,
        **overrides: Any,
    ) -> tuple[Any, CredentialCandidate]:
        values: dict[str, Any] = {
            "name": "Visitor",
            "credential_type": credential_type,
            "action_set_id": (self.entry.id if use_default_set else action_set_id),
        }
        values.update(overrides)
        issued = self.engine.create_credential(**values)
        return issued, CredentialCandidate(token_hash=issued.credential.token_hash)


def test_valid_scan_runs_action_set_and_uses_cooldown(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    issued, candidate = harness.credential()

    first = harness.controller.handle_candidate(candidate)

    assert first.authorised is True
    assert first.action_set == "Carport entry"
    assert first.action_result == "accepted"
    assert harness.client.calls == [
        "automation.announce_visitor",
        "automation.open_carport",
    ]
    assert harness.engine.get_credential(issued.credential.id).use_count == 1  # type: ignore[union-attr]
    assert harness.runtime.snapshot().total_successful_accesses == 1
    audit = harness.engine.list_audit_events(limit=1)[0]
    assert audit.action_set == "Carport entry"
    assert audit.action_result == "accepted"

    second = harness.controller.handle_candidate(candidate)
    assert second.suppressed is True
    assert harness.client.calls == [
        "automation.announce_visitor",
        "automation.open_carport",
    ]
    assert harness.engine.get_credential(issued.credential.id).use_count == 1  # type: ignore[union-attr]

    harness.clock.value = T0 + timedelta(seconds=30)
    third = harness.controller.handle_candidate(candidate)
    assert third.authorised is True
    assert len(harness.client.calls) == 4


def test_cooldown_survives_controller_restart(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    _issued, candidate = harness.credential()
    assert harness.controller.handle_candidate(candidate).authorised is True

    controller = harness.restart_and_build()
    assert controller.handle_candidate(candidate).suppressed is True
    assert len(harness.client.calls) == 2

    harness.clock.value = T0 + timedelta(seconds=30)
    assert controller.handle_candidate(candidate).authorised is True
    assert len(harness.client.calls) == 4


def test_unknown_well_formed_credential_runs_failure_action_and_cooldown(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    candidate = CredentialCandidate(token_hash=token_hash("unknown-token"))

    first = harness.controller.handle_candidate(candidate)
    assert first.authorised is False
    assert first.reason is DenialReason.UNKNOWN_CREDENTIAL
    assert first.action_set == "Unmatched scan"
    assert first.action_result == "accepted"
    assert harness.client.calls == ["automation.announce_unknown_pass"]
    assert harness.runtime.snapshot().total_denied_accesses == 1

    assert harness.controller.handle_candidate(candidate).suppressed is True
    assert harness.client.calls == ["automation.announce_unknown_pass"]

    harness.clock.value = T0 + timedelta(seconds=60)
    third = harness.controller.handle_candidate(candidate)
    assert third.authorised is False
    assert not third.suppressed
    assert len(harness.client.calls) == 2


def test_expired_credential_uses_failure_rule_without_consuming_use(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    issued, candidate = harness.credential(
        credential_type=CredentialType.TEMPORARY,
        valid_until=T0 + timedelta(hours=1),
    )
    harness.clock.value = T0 + timedelta(hours=2)

    outcome = harness.controller.handle_candidate(candidate)

    assert outcome.reason is DenialReason.EXPIRED
    assert outcome.action_set == "Unmatched scan"
    assert harness.client.calls == ["automation.announce_unknown_pass"]
    assert harness.engine.get_credential(issued.credential.id).use_count == 0  # type: ignore[union-attr]


def test_failed_action_stops_later_actions_and_no_retry_happens(tmp_path: Path) -> None:
    client = FakeClient([ActionResult.ACCEPTED, ActionResult.AMBIGUOUS])
    harness = Harness(tmp_path, client=client)
    _issued, candidate = harness.credential()

    outcome = harness.controller.handle_candidate(candidate)

    assert outcome.authorised is True
    assert outcome.action_result == "ambiguous"
    assert outcome.dispatch is not None
    assert [attempt.result.value for attempt in outcome.dispatch.attempts] == [
        "accepted",
        "ambiguous",
    ]
    assert client.calls == ["automation.announce_visitor", "automation.open_carport"]
    with harness.database.connection() as conn:
        attempts = conn.execute(
            "SELECT action_id, result FROM action_attempts ORDER BY position"
        ).fetchall()
    assert [row["result"] for row in attempts] == ["accepted", "ambiguous"]


def test_missing_action_set_fails_closed_without_consuming_credential(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    issued, candidate = harness.credential(use_default_set=False, action_set_id=None)

    outcome = harness.controller.handle_candidate(candidate)

    assert outcome.authorised is False
    assert outcome.reason is DenialReason.ACTION_SET_UNAVAILABLE
    assert outcome.action_result is None
    assert harness.client.calls == []
    assert harness.engine.get_credential(issued.credential.id).use_count == 0  # type: ignore[union-attr]


def test_disabling_set_after_issue_fails_closed_without_consuming(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    issued, candidate = harness.credential()
    harness.store.update_set(
        harness.entry.id,
        name=harness.entry.name,
        cooldown_seconds=harness.entry.cooldown_seconds,
        automations=harness.entry.automations,
        enabled=False,
    )

    outcome = harness.controller.handle_candidate(candidate)
    assert outcome.reason is DenialReason.ACTION_SET_UNAVAILABLE
    assert harness.client.calls == []
    assert harness.engine.get_credential(issued.credential.id).use_count == 0  # type: ignore[union-attr]


def test_dry_run_evaluates_without_claims_usage_or_actions(tmp_path: Path) -> None:
    harness = Harness(
        tmp_path,
        settings=Settings(_env_file=None, dry_run=True),
    )
    issued, candidate = harness.credential()

    outcome = harness.controller.handle_candidate(candidate)

    assert outcome.authorised is True
    assert outcome.action_result is None
    assert harness.client.calls == []
    assert harness.engine.get_credential(issued.credential.id).use_count == 0  # type: ignore[union-attr]


class BlockingClient(FakeClient):
    def __init__(self) -> None:
        super().__init__()
        self.entered = threading.Event()
        self.release = threading.Event()

    def trigger(self, automation: str) -> TriggerOutcome:
        if not self.entered.is_set():
            self.entered.set()
            assert self.release.wait(timeout=2)
        return super().trigger(automation)


def test_in_flight_claim_blocks_rescan_even_after_cooldown_elapsed(tmp_path: Path) -> None:
    client = BlockingClient()
    harness = Harness(tmp_path, cooldown=5, client=client)
    _issued, candidate = harness.credential()
    finished = threading.Event()

    def first_scan() -> None:
        try:
            harness.controller.handle_candidate(candidate)
        finally:
            finished.set()

    thread = threading.Thread(target=first_scan)
    thread.start()
    assert client.entered.wait(timeout=2)
    harness.clock.value = T0 + timedelta(seconds=10)

    blocked = harness.controller.handle_candidate(candidate)
    assert blocked.suppressed is True
    assert client.calls == []

    client.release.set()
    thread.join(timeout=2)
    assert finished.is_set()

    allowed = harness.controller.handle_candidate(candidate)
    assert allowed.authorised is True
    assert len(client.calls) == 4


def test_global_failure_budget_throttles_unique_fake_credentials(tmp_path: Path) -> None:
    settings = Settings(_env_file=None, dry_run=False)
    harness = Harness(tmp_path, settings=settings, failure_max=1, failure_window=60)
    first = CredentialCandidate(token_hash=token_hash("unknown-one"))
    second = CredentialCandidate(token_hash=token_hash("unknown-two"))
    third = CredentialCandidate(token_hash=token_hash("unknown-three"))

    accepted = harness.controller.handle_candidate(first)
    assert accepted.action_result == "accepted"
    assert harness.client.calls == ["automation.announce_unknown_pass"]

    throttled = harness.controller.handle_candidate(second)
    assert throttled.authorised is False
    assert throttled.reason is DenialReason.UNKNOWN_CREDENTIAL
    assert throttled.action_set == "Unmatched scan"
    assert throttled.action_result == "throttled"
    assert harness.client.calls == ["automation.announce_unknown_pass"]
    assert harness.runtime.snapshot().total_denied_accesses == 2
    assert harness.runtime.snapshot().last_action_result == "throttled"
    events = harness.engine.list_audit_events(limit=2)
    assert events[0].action_set == "Unmatched scan"
    assert events[0].action_result == "throttled"
    with harness.database.connection() as conn:
        attempt = conn.execute(
            "SELECT result, detail FROM action_attempts ORDER BY completed_at DESC LIMIT 1"
        ).fetchone()
    assert attempt["result"] == "throttled"
    assert "budget exhausted" in attempt["detail"]

    harness.clock.value = T0 + timedelta(seconds=60)
    recovered = harness.controller.handle_candidate(third)
    assert recovered.action_result == "accepted"
    assert len(harness.client.calls) == 2


def test_generic_qr_without_binding_publishes_event_without_dispatch(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    generic = GenericQrCandidate(content_hash="1" * 64)

    outcome = harness.controller.handle_generic_qr(generic)

    assert outcome.action_set is None
    assert outcome.action_result is None
    assert outcome.suppressed is False
    assert harness.client.calls == []
    assert len(harness.publisher.generic_qr_events) == 1
    event = harness.publisher.generic_qr_events[0]
    assert event.qr_fingerprint == generic.fingerprint
    assert event.action_set is None
    assert event.action_result is None
    with harness.database.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 0


def test_generic_qr_binding_dispatches_once_with_cooldown_and_no_audit(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    notify = harness.store.create_set(
        name="Generic QR notification",
        cooldown_seconds=60,
        automations=["automation.notify_generic_qr"],
    )
    harness.store.set_generic_qr_binding(notify.id)
    generic = GenericQrCandidate(content_hash="2" * 64)

    first = harness.controller.handle_generic_qr(generic)
    assert first.action_set == "Generic QR notification"
    assert first.action_result == "accepted"
    assert harness.client.calls == ["automation.notify_generic_qr"]
    assert len(harness.publisher.generic_qr_events) == 1
    event = harness.publisher.generic_qr_events[0]
    assert event.action_set == "Generic QR notification"
    assert event.action_result == "accepted"
    assert harness.engine.list_audit_events() == []

    suppressed = harness.controller.handle_generic_qr(generic)
    assert suppressed.suppressed is True
    assert harness.client.calls == ["automation.notify_generic_qr"]
    assert len(harness.publisher.generic_qr_events) == 1

    harness.clock.value = T0 + timedelta(seconds=60)
    again = harness.controller.handle_generic_qr(generic)
    assert again.action_result == "accepted"
    assert len(harness.client.calls) == 2
    assert len(harness.publisher.generic_qr_events) == 2
    with harness.database.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 0


def test_generic_qr_notifications_share_global_failure_budget(tmp_path: Path) -> None:
    harness = Harness(tmp_path, failure_max=1, failure_window=60)
    notify = harness.store.create_set(
        name="Generic QR notification",
        cooldown_seconds=60,
        automations=["automation.notify_generic_qr"],
    )
    harness.store.set_generic_qr_binding(notify.id)
    first = GenericQrCandidate(content_hash="3" * 64)
    second = GenericQrCandidate(content_hash="4" * 64)

    accepted = harness.controller.handle_generic_qr(first)
    assert accepted.action_result == "accepted"
    throttled = harness.controller.handle_generic_qr(second)
    assert throttled.action_result == "throttled"
    assert harness.client.calls == ["automation.notify_generic_qr"]
    assert harness.publisher.generic_qr_events[-1].action_result == "throttled"
    with harness.database.connection() as conn:
        attempt = conn.execute(
            "SELECT result, detail FROM action_attempts ORDER BY completed_at DESC LIMIT 1"
        ).fetchone()
    assert attempt["result"] == "throttled"
    assert "budget exhausted" in attempt["detail"]


def test_dry_run_generic_qr_does_not_dispatch_or_publish(tmp_path: Path) -> None:
    harness = Harness(
        tmp_path,
        settings=Settings(_env_file=None, dry_run=True),
    )
    notify = harness.store.create_set(
        name="Generic QR notification",
        cooldown_seconds=60,
        automations=["automation.notify_generic_qr"],
    )
    harness.store.set_generic_qr_binding(notify.id)
    generic = GenericQrCandidate(content_hash="5" * 64)

    outcome = harness.controller.handle_generic_qr(generic)

    assert outcome.action_set is None
    assert harness.client.calls == []
    assert harness.publisher.generic_qr_events == []


def test_suppressed_and_authorised_scans_do_not_consume_failure_budget(tmp_path: Path) -> None:
    settings = Settings(_env_file=None, dry_run=False)
    harness = Harness(tmp_path, settings=settings, failure_max=2, failure_window=60)
    _issued, credential = harness.credential()
    assert harness.controller.handle_candidate(credential).action_result == "accepted"

    failure = CredentialCandidate(token_hash=token_hash("unknown-one"))
    assert harness.controller.handle_candidate(failure).action_result == "accepted"
    assert harness.controller.handle_candidate(failure).suppressed is True
    other = CredentialCandidate(token_hash=token_hash("unknown-two"))
    assert harness.controller.handle_candidate(other).action_result == "accepted"
    third = CredentialCandidate(token_hash=token_hash("unknown-three"))
    assert harness.controller.handle_candidate(third).action_result == "throttled"


def test_good_qr_default_action_runs_for_credential_without_action_set(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    fallback = harness.store.create_set(
        name="Fallback",
        cooldown_seconds=30,
        automations=["automation.default_entry"],
    )
    harness.store.set_good_qr_binding(fallback.id)
    issued, candidate = harness.credential(use_default_set=False, action_set_id=None)

    outcome = harness.controller.handle_candidate(candidate)

    assert outcome.authorised is True
    assert outcome.action_set == "Fallback"
    assert outcome.action_result == "accepted"
    assert harness.client.calls == ["automation.default_entry"]
    assert harness.engine.get_credential(issued.credential.id).use_count == 1  # type: ignore[union-attr]


def test_explicit_action_set_overrides_good_qr_default(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    fallback = harness.store.create_set(
        name="Fallback",
        cooldown_seconds=30,
        automations=["automation.default_entry"],
    )
    harness.store.set_good_qr_binding(fallback.id)
    _issued, candidate = harness.credential()

    outcome = harness.controller.handle_candidate(candidate)

    assert outcome.authorised is True
    assert outcome.action_set == harness.entry.name
    assert harness.client.calls == [
        "automation.announce_visitor",
        "automation.open_carport",
    ]


def test_disabled_good_qr_default_fails_closed(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    fallback = harness.store.create_set(
        name="Fallback",
        cooldown_seconds=30,
        automations=["automation.default_entry"],
    )
    harness.store.set_good_qr_binding(fallback.id)
    harness.store.update_set(
        fallback.id,
        name=fallback.name,
        cooldown_seconds=fallback.cooldown_seconds,
        automations=list(fallback.automations),
        enabled=False,
    )
    issued, candidate = harness.credential(use_default_set=False, action_set_id=None)

    outcome = harness.controller.handle_candidate(candidate)

    assert outcome.authorised is False
    assert outcome.reason is DenialReason.ACTION_SET_UNAVAILABLE
    assert harness.client.calls == []
    assert harness.engine.get_credential(issued.credential.id).use_count == 0  # type: ignore[union-attr]
