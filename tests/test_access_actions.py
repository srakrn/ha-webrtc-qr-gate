from __future__ import annotations

import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from schimudtaccess.access import AccessController
from schimudtaccess.action_config import ActionRegistry
from schimudtaccess.action_dispatch import (
    ActionDispatcher,
    ActionResult,
    CooldownStore,
    DispatchLedger,
    TriggerOutcome,
)
from schimudtaccess.config import Settings
from schimudtaccess.credentials import CredentialEngine, CredentialType, DenialReason, token_hash
from schimudtaccess.db import Database
from schimudtaccess.events import AccessEvent
from schimudtaccess.runtime import RuntimeState
from schimudtaccess.scanner.detector import CredentialCandidate

T0 = datetime(2026, 12, 23, 9, 0, tzinfo=UTC)

ACTIONS = """
version = 1

[actions.announce]
kind = "ha_automation"
automation = "automation.announce_visitor"

[actions.open]
kind = "ha_automation"
automation = "automation.open_carport"

[action_sets.entry]
cooldown_seconds = 30
actions = ["announce", "open"]

[action_sets.unmatched]
cooldown_seconds = 60
actions = ["announce"]

[failures]
unknown_credential = "unmatched"
expired = "unmatched"
"""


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
        self.snapshots: list[Any] = []

    def publish_snapshot(self, snapshot: Any) -> None:
        self.snapshots.append(snapshot)

    def publish_access_event(self, event: AccessEvent) -> None:
        self.events.append(event)

    def close(self) -> None:
        return None


class Harness:
    def __init__(
        self,
        tmp_path: Path,
        *,
        actions: str = ACTIONS,
        client: FakeClient | None = None,
        settings: Settings | None = None,
    ) -> None:
        self.actions_path = tmp_path / "actions.toml"
        self.actions_path.write_text(actions, encoding="utf-8")
        self.settings = settings or Settings(
            _env_file=None,
            dry_run=False,
            actions_config_path=self.actions_path,
            access_point="carport_gate",
            dispatch_in_flight_seconds=30,
        )
        self.clock = FixedClock()
        self.database = Database(tmp_path / "state.db")
        self.database.migrate()
        self.engine = CredentialEngine(
            self.database, timezone=self.settings.timezone, clock=self.clock
        )
        self.registry = ActionRegistry(self.actions_path)
        self.client = client or FakeClient()
        self.runtime = RuntimeState(clock=self.clock)
        self.publisher = RecordingPublisher()
        self.controller = self._controller()

    def _controller(self) -> AccessController:
        return AccessController(
            settings=self.settings,
            engine=self.engine,
            action_registry=self.registry,
            dispatcher=ActionDispatcher(client=self.client, ledger=DispatchLedger(self.database)),
            cooldowns=CooldownStore(self.database),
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
        action_set: str | None = "entry",
        credential_type: CredentialType | str = CredentialType.PERMANENT,
        **overrides: Any,
    ) -> tuple[Any, CredentialCandidate]:
        values: dict[str, Any] = {
            "name": "Visitor",
            "credential_type": credential_type,
            "permitted_access_points": ["carport_gate"],
            "action_set": action_set,
        }
        values.update(overrides)
        issued = self.engine.create_credential(**values)
        return issued, CredentialCandidate(token_hash=issued.credential.token_hash)


def test_valid_scan_runs_action_set_and_uses_cooldown(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    issued, candidate = harness.credential()

    first = harness.controller.handle_candidate(candidate)

    assert first.authorised is True
    assert first.action_set == "entry"
    assert first.action_result == "accepted"
    assert harness.client.calls == [
        "automation.announce_visitor",
        "automation.open_carport",
    ]
    assert harness.engine.get_credential(issued.credential.id).use_count == 1  # type: ignore[union-attr]
    assert harness.runtime.snapshot().total_successful_accesses == 1
    audit = harness.engine.list_audit_events(limit=1)[0]
    assert audit.action_set == "entry"
    assert audit.action_result == "accepted"

    second = harness.controller.handle_candidate(candidate)
    assert second.suppressed is True
    assert second.action_result is None
    assert harness.client.calls == [
        "automation.announce_visitor",
        "automation.open_carport",
    ]
    assert harness.engine.get_credential(issued.credential.id).use_count == 1  # type: ignore[union-attr]
    assert harness.runtime.snapshot().total_successful_accesses == 1

    harness.clock.value = T0 + timedelta(seconds=30)
    third = harness.controller.handle_candidate(candidate)
    assert third.authorised is True
    assert len(harness.client.calls) == 4


def test_cooldown_survives_controller_restart(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    _issued, candidate = harness.credential()
    assert harness.controller.handle_candidate(candidate).authorised is True

    controller = harness.restart_and_build()
    suppressed = controller.handle_candidate(candidate)
    assert suppressed.suppressed is True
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
    assert first.action_set == "unmatched"
    assert first.action_result == "accepted"
    assert harness.client.calls == ["automation.announce_visitor"]
    assert harness.runtime.snapshot().total_denied_accesses == 1

    second = harness.controller.handle_candidate(candidate)
    assert second.suppressed is True
    assert harness.client.calls == ["automation.announce_visitor"]
    assert harness.runtime.snapshot().total_denied_accesses == 1

    harness.clock.value = T0 + timedelta(seconds=60)
    third = harness.controller.handle_candidate(candidate)
    assert third.authorised is False
    assert not third.suppressed
    assert len(harness.client.calls) == 2
    assert harness.runtime.snapshot().total_denied_accesses == 2


def test_expired_credential_uses_failure_rule_without_consuming_use(tmp_path: Path) -> None:
    harness = Harness(tmp_path)
    issued, candidate = harness.credential(
        credential_type=CredentialType.TEMPORARY,
        valid_until=T0 + timedelta(hours=1),
    )
    harness.clock.value = T0 + timedelta(hours=2)

    outcome = harness.controller.handle_candidate(candidate)

    assert outcome.reason is DenialReason.EXPIRED
    assert outcome.action_set == "unmatched"
    assert harness.client.calls == ["automation.announce_visitor"]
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
    issued, candidate = harness.credential(action_set="removed")

    outcome = harness.controller.handle_candidate(candidate)

    assert outcome.authorised is False
    assert outcome.reason is DenialReason.ACTION_SET_UNAVAILABLE
    assert outcome.action_result is None
    assert harness.client.calls == []
    assert harness.engine.get_credential(issued.credential.id).use_count == 0  # type: ignore[union-attr]


def test_removed_action_set_after_issue_fails_closed_but_reload_keeps_working_set(
    tmp_path: Path,
) -> None:
    harness = Harness(tmp_path)
    _issued, candidate = harness.credential()
    replacement = """
version = 1
[actions.other]
kind = "ha_automation"
automation = "automation.other"
[action_sets.other_set]
cooldown_seconds = 10
actions = ["other"]
"""
    harness.actions_path.write_text(replacement, encoding="utf-8")
    harness.actions_path.touch()
    harness.registry.reload()

    outcome = harness.controller.handle_candidate(candidate)
    assert outcome.reason is DenialReason.ACTION_SET_UNAVAILABLE
    assert harness.client.calls == []


def test_dry_run_evaluates_without_claims_usage_or_actions(tmp_path: Path) -> None:
    settings = Settings(
        _env_file=None,
        dry_run=True,
        actions_config_path=tmp_path / "unused.toml",
        access_point="carport_gate",
    )
    harness = Harness(tmp_path, settings=settings)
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
    actions = ACTIONS.replace("cooldown_seconds = 30", "cooldown_seconds = 5")
    client = BlockingClient()
    harness = Harness(tmp_path, actions=actions, client=client)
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
