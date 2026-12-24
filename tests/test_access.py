from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Event
from typing import Any

import pytest

from schimudtaccess.access import AccessController
from schimudtaccess.config import Settings
from schimudtaccess.credentials import (
    CredentialEngine,
    CredentialType,
    DenialReason,
    GateCommandResult,
    token_hash,
)
from schimudtaccess.db import Database
from schimudtaccess.events import AccessEvent
from schimudtaccess.gate import (
    GateCommandOutcome,
    GateState,
    GateStatus,
    MockGateController,
)
from schimudtaccess.runtime import RuntimeState
from schimudtaccess.scanner.detector import CredentialCandidate

T0 = datetime(2026, 12, 23, 9, 0, tzinfo=UTC)


class FixedClock:
    def __init__(self, value: datetime = T0) -> None:
        self.value = value

    def __call__(self) -> datetime:
        return self.value


class RecordingPublisher:
    def __init__(self) -> None:
        self.snapshots: list[Any] = []
        self.access_events: list[AccessEvent] = []
        self.gate_events: list[AccessEvent] = []

    def publish_snapshot(self, snapshot: Any) -> None:
        self.snapshots.append(snapshot)

    def publish_access_event(self, event: AccessEvent) -> None:
        self.access_events.append(event)

    def publish_gate_confirmation(self, event: AccessEvent) -> None:
        self.gate_events.append(event)

    def close(self) -> None:
        return None


def make_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "dry_run": False,
        "gate_controller": "mock",
        "access_point": "carport_gate",
        "gate_confirmation_timeout_seconds": 1.0,
        "gate_confirmation_poll_seconds": 0.01,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def make_controller(
    tmp_path: Path,
    *,
    gate: Any | None = None,
    settings: Settings | None = None,
    start_confirmation_threads: bool = True,
) -> tuple[
    AccessController,
    CredentialEngine,
    MockGateController,
    RuntimeState,
    RecordingPublisher,
]:
    settings = settings or make_settings()
    clock = FixedClock()
    database = Database(tmp_path / "state.db")
    assert database.migrate() == (1, 2, 3, 4)
    engine = CredentialEngine(database, timezone=settings.timezone, clock=clock)
    mock_gate = gate if gate is not None else MockGateController()
    runtime = RuntimeState(clock=clock)
    publisher = RecordingPublisher()
    controller = AccessController(
        settings=settings,
        engine=engine,
        gate_controller=mock_gate,
        runtime=runtime,
        publisher=publisher,
        clock=clock,
        start_confirmation_threads=start_confirmation_threads,
    )
    return controller, engine, mock_gate, runtime, publisher


def make_credential(
    engine: CredentialEngine,
    *,
    credential_type: CredentialType | str = CredentialType.PERMANENT,
    **overrides: Any,
) -> tuple[Any, CredentialCandidate]:
    values: dict[str, Any] = {
        "name": "Visitor",
        "credential_type": credential_type,
        "permitted_access_points": ["carport_gate"],
    }
    values.update(overrides)
    issued = engine.create_credential(**values)
    return issued, CredentialCandidate(token_hash=issued.credential.token_hash)


def test_valid_candidate_opens_gate_once_and_audits(tmp_path: Path) -> None:
    controller, engine, gate, runtime, publisher = make_controller(tmp_path)
    issued, candidate = make_credential(engine)

    outcome = controller.handle_candidate(candidate)

    assert outcome.authorised is True
    assert outcome.gate_command_result == GateCommandResult.SUBMITTED.value
    assert outcome.gate_confirmed is True
    assert len(gate.commands) == 1
    events = engine.list_audit_events()
    assert len(events) == 1
    event = events[0]
    assert event.authorised is True
    assert event.credential_id == issued.credential.id
    assert event.gate_command_result == GateCommandResult.SUBMITTED.value
    assert event.gate_confirmed_at is not None
    assert event.denial_reason is None
    snapshot = runtime.snapshot()
    assert snapshot.total_successful_accesses == 1
    assert snapshot.total_denied_accesses == 0
    assert snapshot.last_authorised_access_at == T0
    assert snapshot.last_gate_confirmed_at is not None
    assert snapshot.ha_connected is True
    assert len(publisher.access_events) == 1
    assert len(publisher.gate_events) == 1
    assert publisher.access_events[0].authorised is True
    assert publisher.access_events[0].credential_name == "Visitor"
    assert issued.token not in repr(publisher.access_events)
    assert issued.token not in repr(publisher.gate_events)
    assert issued.token not in repr(events)


def test_invalid_credential_is_denied_audited_and_never_opens_gate(tmp_path: Path) -> None:
    controller, engine, gate, runtime, publisher = make_controller(tmp_path)
    issued, candidate = make_credential(engine)
    engine.revoke_credential(issued.credential.id, at=T0)

    outcome = controller.handle_candidate(candidate)

    assert outcome.authorised is False
    assert outcome.reason is DenialReason.REVOKED
    assert gate.commands == ()
    events = engine.list_audit_events()
    assert len(events) == 1
    assert events[0].authorised is False
    assert events[0].denial_reason is DenialReason.REVOKED
    assert events[0].credential_id == issued.credential.id
    assert runtime.snapshot().total_denied_accesses == 1
    assert runtime.snapshot().total_successful_accesses == 0
    assert len(publisher.access_events) == 1
    assert publisher.access_events[0].denial_reason == "revoked"


def test_unknown_candidate_is_denied_and_audited(tmp_path: Path) -> None:
    controller, engine, gate, runtime, _publisher = make_controller(tmp_path)
    candidate = CredentialCandidate(token_hash=token_hash("unknown-token" * 4))

    outcome = controller.handle_candidate(candidate)

    assert outcome.authorised is False
    assert outcome.reason is DenialReason.UNKNOWN_CREDENTIAL
    assert gate.commands == ()
    events = engine.list_audit_events()
    assert len(events) == 1
    assert events[0].credential_id is None
    assert events[0].denial_reason is DenialReason.UNKNOWN_CREDENTIAL
    assert runtime.snapshot().total_denied_accesses == 1


@pytest.mark.parametrize(
    ("gate_state", "expected_reason"),
    [
        (GateState.OPEN, DenialReason.GATE_NOT_CLOSED),
        (GateState.MOVING, DenialReason.GATE_NOT_CLOSED),
        (GateState.UNKNOWN, DenialReason.GATE_STATE_UNKNOWN),
        (GateState.UNAVAILABLE, DenialReason.GATE_STATE_UNAVAILABLE),
    ],
)
def test_gate_safety_state_denies_without_consuming_usage(
    tmp_path: Path, gate_state: GateState, expected_reason: DenialReason
) -> None:
    gate = MockGateController(initial_state=gate_state)
    controller, engine, gate, runtime, publisher = make_controller(tmp_path, gate=gate)
    issued, candidate = make_credential(engine, credential_type=CredentialType.SINGLE_USE)

    outcome = controller.handle_candidate(candidate)

    assert outcome.authorised is False
    assert outcome.reason is expected_reason
    assert gate.commands == ()
    loaded = engine.get_credential(issued.credential.id)
    assert loaded is not None and loaded.use_count == 0
    events = engine.list_audit_events()
    assert len(events) == 1
    assert events[0].authorised is False
    assert events[0].denial_reason is expected_reason
    assert events[0].credential_id == issued.credential.id
    assert runtime.snapshot().total_denied_accesses == 1
    assert len(publisher.access_events) == 1


@pytest.mark.parametrize(
    ("command_result", "expected_result"),
    [
        (GateCommandResult.FAILED, GateCommandResult.FAILED),
        (GateCommandResult.AMBIGUOUS, GateCommandResult.AMBIGUOUS),
    ],
)
def test_failed_or_ambiguous_gate_command_is_not_retried_and_consumes_single_use(
    tmp_path: Path, command_result: GateCommandResult, expected_result: GateCommandResult
) -> None:
    gate = MockGateController(open_result=command_result, state_after_open=None)
    gate.set_state(GateState.CLOSED)
    controller, engine, gate, _runtime, publisher = make_controller(tmp_path, gate=gate)
    issued, candidate = make_credential(engine, credential_type=CredentialType.SINGLE_USE)

    outcome = controller.handle_candidate(candidate)

    assert outcome.authorised is True
    assert outcome.gate_command_result == expected_result.value
    assert outcome.gate_confirmed is False
    assert len(gate.commands) == 1
    loaded = engine.get_credential(issued.credential.id)
    assert loaded is not None and loaded.use_count == 1
    events = engine.list_audit_events()
    assert len(events) == 1
    assert events[0].authorised is True
    assert events[0].gate_command_result == expected_result.value
    assert events[0].gate_confirmed_at is None
    second = controller.handle_candidate(candidate)
    assert second.reason is DenialReason.USAGE_LIMIT_REACHED
    assert len(gate.commands) == 1
    assert len(publisher.access_events) == 2


def test_exception_from_gate_open_is_ambiguous_and_not_retried(tmp_path: Path) -> None:
    class RaisingGate(MockGateController):
        def open_gate(self) -> GateCommandOutcome:
            raise RuntimeError("adapter exploded")

    gate = RaisingGate(initial_state=GateState.CLOSED, state_after_open=None)
    controller, engine, _gate, _runtime, _publisher = make_controller(tmp_path, gate=gate)
    issued, candidate = make_credential(engine, credential_type=CredentialType.SINGLE_USE)

    outcome = controller.handle_candidate(candidate)

    assert outcome.authorised is True
    assert outcome.gate_command_result == GateCommandResult.AMBIGUOUS.value
    loaded = engine.get_credential(issued.credential.id)
    assert loaded is not None and loaded.use_count == 1
    event = engine.list_audit_events()[0]
    assert event.gate_command_result == GateCommandResult.AMBIGUOUS.value


def test_async_confirmation_updates_audit_and_publishes_event(tmp_path: Path) -> None:
    gate = MockGateController(initial_state=GateState.CLOSED, state_after_open=None)
    settings = make_settings(
        gate_confirmation_timeout_seconds=1.0,
        gate_confirmation_poll_seconds=0.01,
    )
    controller, engine, gate, runtime, publisher = make_controller(
        tmp_path, gate=gate, settings=settings
    )
    _issued, candidate = make_credential(engine)

    outcome = controller.handle_candidate(candidate)
    assert outcome.authorised is True
    assert outcome.gate_confirmed is False
    assert engine.list_audit_events()[0].gate_confirmed_at is None

    gate.set_state(GateState.OPEN)
    assert controller.wait_for_confirmations(timeout=2.0) is True
    event = engine.list_audit_events()[0]
    assert event.gate_confirmed_at is not None
    assert runtime.snapshot().last_gate_confirmed_at is not None
    assert len(publisher.gate_events) == 1
    assert publisher.gate_events[0].gate_confirmation is True
    controller.close()


def test_dry_run_evaluates_without_audit_usage_or_gate_command(tmp_path: Path) -> None:
    settings = make_settings(dry_run=True)
    controller, engine, gate, runtime, publisher = make_controller(tmp_path, settings=settings)
    issued, candidate = make_credential(engine)

    outcome = controller.handle_candidate(candidate)

    assert outcome.authorised is True
    assert outcome.audit_event_id is None
    assert outcome.gate_command_result is None
    assert gate.commands == ()
    loaded = engine.get_credential(issued.credential.id)
    assert loaded is not None and loaded.use_count == 0
    assert engine.list_audit_events() == []
    assert runtime.snapshot().total_successful_accesses == 0
    assert publisher.access_events == []


def test_gate_state_check_exception_denies_fail_closed(tmp_path: Path) -> None:
    class BrokenStateGate(MockGateController):
        def get_state(self) -> GateStatus:
            raise RuntimeError("cannot read state")

    gate = BrokenStateGate()
    controller, engine, _gate, runtime, _publisher = make_controller(tmp_path, gate=gate)
    issued, candidate = make_credential(engine, credential_type=CredentialType.SINGLE_USE)

    outcome = controller.handle_candidate(candidate)

    assert outcome.authorised is False
    assert outcome.reason is DenialReason.GATE_STATE_UNAVAILABLE
    loaded = engine.get_credential(issued.credential.id)
    assert loaded is not None and loaded.use_count == 0
    assert len(engine.list_audit_events()) == 1
    assert runtime.snapshot().ha_connected is False


def test_credential_expiry_and_access_point_handled(tmp_path: Path) -> None:
    controller, engine, gate, _runtime, _publisher = make_controller(tmp_path)
    expired_issue, expired_candidate = make_credential(
        engine,
        credential_type=CredentialType.TEMPORARY,
        valid_until=T0 + timedelta(hours=1),
    )
    controller_now = FixedClock(T0 + timedelta(hours=2))
    controller._clock = controller_now  # type: ignore[attr-defined]
    outcome = controller.handle_candidate(expired_candidate)
    assert outcome.reason is DenialReason.EXPIRED
    assert gate.commands == ()
    assert expired_issue.credential.id in {
        event.credential_id for event in engine.list_audit_events()
    }

    other_issue, other_candidate = make_credential(engine, permitted_access_points=["other_gate"])
    outcome = controller.handle_candidate(other_candidate)
    assert outcome.reason is DenialReason.ACCESS_POINT_NOT_PERMITTED
    assert other_issue.credential.id in {
        event.credential_id for event in engine.list_audit_events()
    }


def test_credential_expiring_during_gate_check_is_not_redeemed(tmp_path: Path) -> None:
    clock = FixedClock()

    class DelayedGate(MockGateController):
        def get_state(self) -> GateStatus:
            clock.value = T0 + timedelta(seconds=2)
            return super().get_state()

    gate = DelayedGate()
    settings = make_settings(database_path=tmp_path / "state.db")
    engine = CredentialEngine.from_settings(settings, clock=clock)
    engine.migrate()
    controller = AccessController(
        settings=settings, engine=engine, gate_controller=gate, runtime=RuntimeState(), clock=clock
    )
    issued, candidate = make_credential(
        engine, credential_type=CredentialType.TEMPORARY, valid_until=T0 + timedelta(seconds=1)
    )

    assert controller.handle_candidate(candidate).reason is DenialReason.EXPIRED
    assert gate.commands == ()
    assert engine.get_credential(issued.credential.id).use_count == 0


def test_disable_during_gate_check_does_not_consume_credential(tmp_path: Path) -> None:
    stop = Event()

    class InterruptedGate(MockGateController):
        def get_state(self) -> GateStatus:
            stop.set()
            return super().get_state()

    controller, engine, gate, _, _ = make_controller(tmp_path, gate=InterruptedGate())
    issued, candidate = make_credential(engine, credential_type=CredentialType.SINGLE_USE)

    assert not controller.handle_candidate(candidate, stop_event=stop).authorised
    assert gate.commands == ()
    assert engine.get_credential(issued.credential.id).use_count == 0


def test_disable_after_reservation_records_cancelled_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stop = Event()
    controller, engine, gate, runtime, _ = make_controller(tmp_path)
    _, candidate = make_credential(engine, credential_type=CredentialType.SINGLE_USE)
    record_authorised = runtime.record_authorised

    def disable_before_command(at: datetime) -> None:
        record_authorised(at)
        stop.set()

    monkeypatch.setattr(runtime, "record_authorised", disable_before_command)
    outcome = controller.handle_candidate(candidate, stop_event=stop)
    assert outcome.gate_command_result == GateCommandResult.CANCELLED
    assert gate.commands == ()
    assert engine.list_audit_events()[0].gate_command_result == GateCommandResult.CANCELLED


def test_movement_after_submitted_command_is_not_confirmation(tmp_path: Path) -> None:
    gate = MockGateController(state_after_open=GateState.MOVING)
    controller, engine, _, runtime, publisher = make_controller(
        tmp_path, gate=gate, start_confirmation_threads=False
    )
    _, candidate = make_credential(engine)

    assert not controller.handle_candidate(candidate).gate_confirmed
    assert engine.list_audit_events()[0].gate_confirmed_at is None
    assert runtime.snapshot().last_gate_confirmed_at is None
    assert publisher.gate_events == []
