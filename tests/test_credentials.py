from __future__ import annotations

import hashlib
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import UTC, datetime, time, timedelta
from pathlib import Path
from typing import Any

import pytest

from schimudtaccess.credentials import (
    CredentialEngine,
    CredentialNotFoundError,
    CredentialStoreError,
    CredentialType,
    CredentialValidationError,
    DenialReason,
    RecurringWindow,
    token_hash,
)
from schimudtaccess.db import Database
from schimudtaccess.scanner.detector import parse_credential_payload

T0 = datetime(2026, 12, 23, 9, 0, tzinfo=UTC)


class FixedClock:
    def __init__(self, value: datetime = T0) -> None:
        self.value = value

    def __call__(self) -> datetime:
        return self.value

    def advance(self, **kwargs: float) -> datetime:
        self.value = self.value + timedelta(**kwargs)
        return self.value


def make_engine(
    tmp_path: Path,
    *,
    clock: FixedClock | None = None,
    timezone: str = "Asia/Bangkok",
    token_factory: Any = None,
) -> tuple[CredentialEngine, FixedClock]:
    clock = clock or FixedClock()
    database = Database(tmp_path / "state.db")
    assert database.migrate() == (1, 2, 3, 4, 5, 6, 7, 8, 9, 10)
    kwargs: dict[str, Any] = {"timezone": timezone, "clock": clock}
    if token_factory is not None:
        kwargs["token_factory"] = token_factory
    return CredentialEngine(database, **kwargs), clock


def create_permanent(engine: CredentialEngine, **overrides: Any) -> Any:
    values: dict[str, Any] = {
        "name": "Alice",
        "credential_type": CredentialType.PERMANENT,
    }
    values.update(overrides)
    return engine.create_credential(**values)


def test_redemption_checks_expiry_after_waiting_for_write_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, clock = make_engine(tmp_path)
    issued = create_permanent(
        engine, credential_type=CredentialType.TEMPORARY, valid_until=T0 + timedelta(seconds=1)
    )
    transaction = engine.database.transaction

    @contextmanager
    def delayed_transaction(*, immediate: bool):
        clock.advance(seconds=2)
        with transaction(immediate=immediate) as conn:
            yield conn

    monkeypatch.setattr(engine.database, "transaction", delayed_transaction)
    result = engine.redeem(issued.credential.token_hash)

    assert result.decision.reason is DenialReason.EXPIRED
    assert result.decision.credential.use_count == 0


def test_create_credential_stores_only_hash_and_hides_raw_token(tmp_path: Path) -> None:
    engine, _clock = make_engine(tmp_path)

    issued = create_permanent(engine, notes="  delivery  ")
    credential = issued.credential

    assert len(issued.token) == 24
    assert credential.token_hash == token_hash(issued.token)
    assert credential.token_hash == hashlib.sha256(issued.token.encode()).hexdigest()
    assert credential.fingerprint == credential.token_hash[:12]
    assert issued.payload == f"sa:v2:{issued.token}"
    candidate = parse_credential_payload(issued.payload)
    assert candidate is not None
    assert candidate.token_hash == credential.token_hash
    assert issued.token not in repr(issued)
    assert issued.token not in str(issued)
    assert repr(issued).endswith("token=<redacted>)")
    assert credential.credential_type is CredentialType.PERMANENT
    assert credential.valid_from == T0
    assert credential.valid_until is None
    assert credential.max_uses is None
    assert credential.use_count == 0
    assert credential.action_set_id is None
    assert credential.recurring_windows == ()
    assert credential.notes == "delivery"
    assert credential.created_at == T0
    assert credential.revoked_at is None
    assert credential.last_accessed_at is None

    conn = sqlite3.connect(tmp_path / "state.db")
    try:
        rows = conn.execute("SELECT * FROM credentials").fetchall()
        audit_rows = conn.execute("SELECT * FROM audit_events").fetchall()
    finally:
        conn.close()
    dumped = repr(rows) + repr(audit_rows)
    assert issued.token not in dumped
    assert issued.payload not in dumped
    assert credential.token_hash in dumped

    second = create_permanent(engine, name="Alice 2")
    assert second.token != issued.token
    assert second.credential.token_hash != credential.token_hash


def test_records_are_persisted_and_reloaded(tmp_path: Path) -> None:
    engine, _clock = make_engine(tmp_path)
    issued = create_permanent(engine)

    loaded = engine.get_credential(issued.credential.id)
    assert loaded == issued.credential
    assert engine.get_credential("missing") is None
    assert [item.id for item in engine.list_credentials()] == [issued.credential.id]

    engine.revoke_credential(issued.credential.id)
    assert engine.list_credentials() == []
    revoked = engine.list_credentials(include_revoked=True)
    assert len(revoked) == 1
    assert revoked[0].revoked_at is not None


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"credential_type": "bogus"}, "unknown credential type"),
        ({"name": ""}, "name must not be empty"),
        ({"name": "   "}, "name must not be empty"),
        ({"name": "a" * 201}, "at most 200"),
        ({"name": "bad\x00name"}, "control characters"),
        ({"notes": "x" * 2001}, "at most 2000"),
        ({"notes": "bad\x00notes"}, "NUL"),
        ({"max_uses": 1}, "permanent credentials cannot have max_uses"),
        ({"valid_from": T0.replace(tzinfo=None)}, "timezone-aware"),
        ({"valid_until": T0.replace(tzinfo=None)}, "timezone-aware"),
    ],
)
def test_create_credential_rejects_invalid_common_input(
    tmp_path: Path, overrides: dict[str, Any], message: str
) -> None:
    engine, _clock = make_engine(tmp_path)

    with pytest.raises(CredentialValidationError, match=message):
        create_permanent(engine, **overrides)


def test_credential_type_policy_validation(tmp_path: Path) -> None:
    engine, _clock = make_engine(tmp_path)

    with pytest.raises(CredentialValidationError, match="temporary credentials require"):
        create_permanent(engine, credential_type=CredentialType.TEMPORARY)
    with pytest.raises(CredentialValidationError, match="temporary credentials cannot have"):
        create_permanent(
            engine,
            credential_type=CredentialType.TEMPORARY,
            valid_until=T0 + timedelta(hours=1),
            max_uses=1,
        )
    with pytest.raises(CredentialValidationError, match="single_use credentials always"):
        create_permanent(engine, credential_type=CredentialType.SINGLE_USE, max_uses=2)
    with pytest.raises(CredentialValidationError, match="limited_use credentials require"):
        create_permanent(engine, credential_type=CredentialType.LIMITED_USE)
    with pytest.raises(CredentialValidationError, match="max_uses must be a positive integer"):
        create_permanent(engine, credential_type=CredentialType.LIMITED_USE, max_uses=0)
    with pytest.raises(CredentialValidationError, match="max_uses must be a positive integer"):
        create_permanent(engine, credential_type=CredentialType.LIMITED_USE, max_uses=True)
    with pytest.raises(CredentialValidationError, match="recurring credentials require"):
        create_permanent(engine, credential_type=CredentialType.RECURRING)
    window = RecurringWindow(days=frozenset({0}), start=time(9), end=time(17))
    with pytest.raises(CredentialValidationError, match="only allowed for recurring"):
        create_permanent(engine, recurring_windows=[window])
    with pytest.raises(CredentialValidationError, match="valid_until must be after"):
        create_permanent(
            engine,
            credential_type=CredentialType.TEMPORARY,
            valid_from=T0 + timedelta(hours=2),
            valid_until=T0 + timedelta(hours=1),
        )
    with pytest.raises(CredentialValidationError, match="valid_until must be in the future"):
        create_permanent(
            engine,
            credential_type=CredentialType.TEMPORARY,
            valid_from=T0 - timedelta(hours=1),
            valid_until=T0,
        )


def test_update_valid_until_extends_and_expires_immediately(tmp_path: Path) -> None:
    engine, clock = make_engine(tmp_path)
    issued = engine.create_credential(
        name="Visitor",
        credential_type=CredentialType.TEMPORARY,
        valid_until=T0 + timedelta(hours=2),
    )
    extended = engine.update_valid_until(issued.credential.id, T0 + timedelta(hours=5))
    assert extended.valid_until == T0 + timedelta(hours=5)
    assert extended.token_hash == issued.credential.token_hash
    assert engine.get_credential(issued.credential.id) == extended

    clock.advance(hours=3)
    decision = engine.evaluate(issued.credential.token_hash)
    assert decision.authorised is True

    with pytest.raises(CredentialValidationError, match="after valid_from"):
        engine.update_valid_until(issued.credential.id, T0)
    with pytest.raises(CredentialValidationError, match="in the future"):
        engine.update_valid_until(issued.credential.id, T0 + timedelta(hours=2))
    with pytest.raises(CredentialValidationError, match="require valid_until"):
        engine.update_valid_until(issued.credential.id, None)

    engine.update_valid_until(issued.credential.id, T0 + timedelta(hours=4))
    clock.advance(hours=2)
    expired = engine.evaluate(issued.credential.token_hash)
    assert expired.reason is DenialReason.EXPIRED


def test_regenerate_credential_revokes_old_token_and_keeps_state(tmp_path: Path) -> None:
    engine, _clock = make_engine(tmp_path)
    original = engine.create_credential(
        name="Visitor",
        credential_type=CredentialType.TEMPORARY,
        valid_until=T0 + timedelta(days=1),
        notes="keep me",
    )
    rotated = engine.regenerate_credential(original.credential.id)

    assert rotated.token != original.token
    assert rotated.credential.id == original.credential.id
    assert rotated.credential.token_hash == token_hash(rotated.token)
    assert rotated.credential.token_hash != original.credential.token_hash
    assert rotated.credential.valid_from == original.credential.valid_from
    assert rotated.credential.valid_until == original.credential.valid_until
    assert rotated.credential.notes == original.credential.notes
    assert rotated.credential.use_count == 0
    assert engine.get_credential(original.credential.id) == rotated.credential

    assert engine.evaluate(original.credential.token_hash).reason is DenialReason.UNKNOWN_CREDENTIAL
    assert engine.evaluate(rotated.credential.token_hash).authorised is True
    old_redemption = engine.redeem(original.credential.token_hash)
    assert old_redemption.decision.reason is DenialReason.UNKNOWN_CREDENTIAL
    assert old_redemption.decision.credential is None
    new_redemption = engine.redeem(rotated.credential.token_hash)
    assert new_redemption.decision.authorised is True
    assert new_redemption.decision.credential is not None
    assert new_redemption.decision.credential.use_count == 1


def test_regenerate_credential_preserves_usage_limit(tmp_path: Path) -> None:
    engine, _clock = make_engine(tmp_path)
    limited = engine.create_credential(
        name="One time",
        credential_type=CredentialType.LIMITED_USE,
        max_uses=1,
    )
    first = engine.redeem(limited.credential.token_hash)
    assert first.decision.authorised is True

    rotated = engine.regenerate_credential(limited.credential.id)
    assert rotated.credential.use_count == 1
    assert engine.evaluate(rotated.credential.token_hash).reason is DenialReason.USAGE_LIMIT_REACHED


def test_regenerate_credential_rejects_missing_and_revoked(tmp_path: Path) -> None:
    engine, _clock = make_engine(tmp_path)
    with pytest.raises(CredentialNotFoundError):
        engine.regenerate_credential("missing")

    revoked = engine.create_credential(
        name="Revoked", credential_type=CredentialType.PERMANENT
    ).credential
    engine.revoke_credential(revoked.id)
    with pytest.raises(CredentialValidationError, match="revoked credentials"):
        engine.regenerate_credential(revoked.id)


def test_permanent_credential_accepts_optional_expiry(tmp_path: Path) -> None:
    engine, clock = make_engine(tmp_path)
    issued = create_permanent(engine, valid_until=T0 + timedelta(hours=2))
    assert issued.credential.valid_until == T0 + timedelta(hours=2)
    assert engine.evaluate(issued.credential.token_hash).authorised is True
    clock.advance(hours=2)
    assert engine.evaluate(issued.credential.token_hash).reason is DenialReason.EXPIRED


def test_update_valid_until_handles_optional_and_unsupported_credentials(
    tmp_path: Path,
) -> None:
    engine, _clock = make_engine(tmp_path)
    limited = engine.create_credential(
        name="Limited",
        credential_type=CredentialType.LIMITED_USE,
        max_uses=2,
    )
    expiry = T0 + timedelta(days=1)
    assert engine.update_valid_until(limited.credential.id, expiry).valid_until == expiry
    assert engine.update_valid_until(limited.credential.id, None).valid_until is None

    permanent = engine.create_credential(name="Permanent", credential_type=CredentialType.PERMANENT)
    assert engine.update_valid_until(permanent.credential.id, expiry).valid_until == expiry
    assert engine.update_valid_until(permanent.credential.id, None).valid_until is None

    revoked = engine.create_credential(
        name="Revoked",
        credential_type=CredentialType.TEMPORARY,
        valid_until=T0 + timedelta(days=2),
    ).credential
    engine.revoke_credential(revoked.id)
    with pytest.raises(CredentialValidationError, match="revoked credentials"):
        engine.update_valid_until(revoked.id, T0 + timedelta(days=3))

    with pytest.raises(CredentialNotFoundError):
        engine.update_valid_until("missing", expiry)


def test_all_credential_types_create_and_persist(tmp_path: Path) -> None:
    engine, _clock = make_engine(tmp_path)
    window = RecurringWindow(days=frozenset({0, 1}), start=time(9), end=time(17))

    temporary = engine.create_credential(
        name="Temp",
        credential_type="temporary",
        valid_until=T0 + timedelta(hours=2),
    )
    single = engine.create_credential(
        name="Single",
        credential_type="single_use",
    )
    limited = engine.create_credential(
        name="Limited",
        credential_type="limited_use",
        max_uses=3,
        valid_until=T0 + timedelta(days=1),
    )
    recurring = engine.create_credential(
        name="Recurring",
        credential_type="recurring",
        recurring_windows=[window],
        max_uses=5,
    )

    assert temporary.credential.valid_until == T0 + timedelta(hours=2)
    assert single.credential.max_uses == 1
    assert limited.credential.max_uses == 3
    assert recurring.credential.recurring_windows == (window,)
    assert recurring.credential.max_uses == 5
    assert engine.get_credential(single.credential.id) == single.credential
    assert len(engine.list_credentials()) == 4


def test_recurring_window_validation_and_serialization() -> None:
    with pytest.raises(CredentialValidationError):
        RecurringWindow(days=frozenset(), start=time(9), end=time(17))
    with pytest.raises(CredentialValidationError):
        RecurringWindow(days=frozenset({7}), start=time(9), end=time(17))
    with pytest.raises(CredentialValidationError):
        RecurringWindow(days=frozenset({True}), start=time(9), end=time(17))
    with pytest.raises(CredentialValidationError):
        RecurringWindow(days=frozenset({0}), start=time(9), end=time(9))

    window = RecurringWindow(days=frozenset({0, 3}), start=time(22), end=time(6))
    restored = RecurringWindow.from_dict(window.to_dict())
    assert restored == window


def test_evaluate_allows_valid_credential_and_denies_without_mutation(tmp_path: Path) -> None:
    engine, _clock = make_engine(tmp_path)
    issued = create_permanent(engine)
    fingerprint = issued.credential.token_hash

    decision = engine.evaluate(fingerprint)
    assert decision.authorised is True
    assert decision.reason is None
    assert decision.fingerprint == fingerprint[:12]
    assert decision.credential is not None
    assert decision.credential.use_count == 0

    unknown = engine.evaluate("0" * 64)
    assert unknown.authorised is False
    assert unknown.reason is DenialReason.UNKNOWN_CREDENTIAL
    assert unknown.credential is None

    assert engine.list_audit_events() == []
    loaded = engine.get_credential(issued.credential.id)
    assert loaded is not None and loaded.use_count == 0


def test_expiry_not_yet_valid_and_revocation(tmp_path: Path) -> None:
    engine, clock = make_engine(tmp_path)
    issued = engine.create_credential(
        name="Future",
        credential_type=CredentialType.TEMPORARY,
        valid_from=T0 + timedelta(hours=1),
        valid_until=T0 + timedelta(hours=2),
    )
    token = issued.credential.token_hash

    assert engine.evaluate(token, at=T0).reason is DenialReason.NOT_YET_VALID
    assert engine.evaluate(token, at=T0 + timedelta(hours=1)).authorised
    assert engine.evaluate(token, at=T0 + timedelta(hours=2)).reason is (DenialReason.EXPIRED)

    clock.value = T0 + timedelta(minutes=30)
    revoked = engine.revoke_credential(issued.credential.id)
    assert revoked.revoked_at == T0 + timedelta(minutes=30)
    again = engine.revoke_credential(issued.credential.id, at=T0 + timedelta(hours=3))
    assert again.revoked_at == revoked.revoked_at
    assert engine.evaluate(token, at=T0 + timedelta(hours=1, minutes=30)).reason is (
        DenialReason.REVOKED
    )
    with pytest.raises(CredentialNotFoundError):
        engine.revoke_credential("missing")


def test_limited_use_and_single_use_redemption_limits(tmp_path: Path) -> None:
    engine, clock = make_engine(tmp_path)
    limited = engine.create_credential(
        name="Limited",
        credential_type=CredentialType.LIMITED_USE,
        max_uses=2,
    )
    token = limited.credential.token_hash

    first = engine.redeem(token)
    assert first.decision.authorised is True
    assert first.remaining_uses == 1
    assert first.audit_event_id is not None
    assert first.decision.credential is not None
    assert first.decision.credential.use_count == 1
    assert first.decision.credential.last_accessed_at == T0

    clock.advance(minutes=5)
    second = engine.redeem(token)
    assert second.decision.authorised is True
    assert second.remaining_uses == 0
    assert second.decision.credential is not None
    assert second.decision.credential.use_count == 2

    third = engine.redeem(token)
    assert third.decision.authorised is False
    assert third.decision.reason is DenialReason.USAGE_LIMIT_REACHED
    assert third.remaining_uses == 0
    assert engine.evaluate(token).reason is DenialReason.USAGE_LIMIT_REACHED

    single = engine.create_credential(
        name="Single",
        credential_type=CredentialType.SINGLE_USE,
    )
    single_token = single.credential.token_hash
    allowed = engine.redeem(single_token)
    assert allowed.decision.authorised is True
    assert allowed.remaining_uses == 0
    denied = engine.redeem(single_token)
    assert denied.decision.authorised is False
    assert denied.decision.reason is DenialReason.USAGE_LIMIT_REACHED

    loaded = engine.get_credential(limited.credential.id)
    assert loaded is not None and loaded.use_count == 2
    single_loaded = engine.get_credential(single.credential.id)
    assert single_loaded is not None and single_loaded.use_count == 1


def test_recurring_schedule_uses_configured_timezone_and_overnight_windows(
    tmp_path: Path,
) -> None:
    engine, _clock = make_engine(tmp_path, timezone="Asia/Bangkok")
    daytime = RecurringWindow(
        days=frozenset({0}),  # Monday
        start=time(9, 0),
        end=time(17, 0),
    )
    recurrence = engine.create_credential(
        name="Weekday",
        credential_type=CredentialType.RECURRING,
        valid_from=datetime(2026, 12, 1, tzinfo=UTC),
        recurring_windows=[daytime],
    )
    token = recurrence.credential.token_hash

    # Bangkok is UTC+7: Monday 02:00 UTC == Monday 09:00 Bangkok.
    assert engine.evaluate(token, at=datetime(2026, 12, 21, 2, 0, tzinfo=UTC)).authorised
    assert engine.evaluate(token, at=datetime(2026, 12, 21, 9, 59, tzinfo=UTC)).authorised
    assert engine.evaluate(token, at=datetime(2026, 12, 21, 1, 59, tzinfo=UTC)).reason is (
        DenialReason.OUTSIDE_SCHEDULE
    )
    assert engine.evaluate(token, at=datetime(2026, 12, 21, 10, 0, tzinfo=UTC)).reason is (
        DenialReason.OUTSIDE_SCHEDULE
    )
    assert engine.evaluate(token, at=datetime(2026, 12, 20, 3, 0, tzinfo=UTC)).reason is (
        DenialReason.OUTSIDE_SCHEDULE
    )

    overnight = RecurringWindow(days=frozenset({4}), start=time(22, 0), end=time(6, 0))  # Friday
    night = engine.create_credential(
        name="Friday night",
        credential_type=CredentialType.RECURRING,
        valid_from=datetime(2026, 12, 1, tzinfo=UTC),
        recurring_windows=[overnight],
    )
    night_token = night.credential.token_hash
    # Friday 22:00-06:00 Bangkok: Fri 15:00 UTC through Sat 23:00 UTC.
    assert engine.evaluate(night_token, at=datetime(2026, 12, 25, 15, 0, tzinfo=UTC)).authorised
    assert engine.evaluate(night_token, at=datetime(2026, 12, 25, 16, 0, tzinfo=UTC)).authorised
    assert engine.evaluate(night_token, at=datetime(2026, 12, 25, 19, 0, tzinfo=UTC)).authorised
    assert engine.evaluate(night_token, at=datetime(2026, 12, 25, 14, 59, tzinfo=UTC)).reason is (
        DenialReason.OUTSIDE_SCHEDULE
    )
    assert engine.evaluate(night_token, at=datetime(2026, 12, 25, 23, 0, tzinfo=UTC)).reason is (
        DenialReason.OUTSIDE_SCHEDULE
    )
    assert engine.evaluate(night_token, at=datetime(2026, 12, 26, 19, 0, tzinfo=UTC)).reason is (
        DenialReason.OUTSIDE_SCHEDULE
    )


def test_redeem_audit_log_for_authorised_and_denied_attempts(tmp_path: Path) -> None:
    engine, clock = make_engine(tmp_path)
    issued = create_permanent(engine)
    token = issued.credential.token_hash

    allowed = engine.redeem(token)
    assert allowed.audit_event_id is not None
    denied = engine.redeem("f" * 64)
    assert denied.decision.reason is DenialReason.UNKNOWN_CREDENTIAL
    assert denied.audit_event_id is not None

    engine.revoke_credential(issued.credential.id)
    revoked = engine.redeem(token)
    assert revoked.decision.reason is DenialReason.REVOKED

    events = engine.list_audit_events()
    assert [event.authorised for event in events] == [False, False, True]
    assert events[0].denial_reason is DenialReason.REVOKED
    assert events[0].credential_id == issued.credential.id
    assert events[1].denial_reason is DenialReason.UNKNOWN_CREDENTIAL
    assert events[1].credential_id is None
    assert events[1].credential_fingerprint == "f" * 12
    assert events[2].authorised is True
    assert events[2].denial_reason is None
    assert events[2].timestamp == T0
    assert events[2].credential_fingerprint == issued.credential.fingerprint
    assert issued.token not in repr(events)
    assert all(event.id > 0 for event in events)

    filtered = engine.list_audit_events(credential_id=issued.credential.id)
    assert len(filtered) == 2
    assert all(event.credential_id == issued.credential.id for event in filtered)

    clock.advance(seconds=1)
    with pytest.raises(CredentialValidationError):
        engine.list_audit_events(limit=0)
    with pytest.raises(CredentialValidationError):
        engine.list_audit_events(limit=1001)


@pytest.mark.parametrize(("max_uses", "threads"), [(1, 12), (3, 12)])
def test_concurrent_redemption_is_atomic(tmp_path: Path, max_uses: int, threads: int) -> None:
    engine, _clock = make_engine(tmp_path)
    issued = engine.create_credential(
        name="Concurrent",
        credential_type=CredentialType.LIMITED_USE,
        max_uses=max_uses,
    )
    token = issued.credential.token_hash
    barrier = threading.Barrier(threads)

    def attempt(_: int) -> Any:
        barrier.wait(timeout=5)
        return engine.redeem(token, at=T0)

    with ThreadPoolExecutor(max_workers=threads) as executor:
        results = list(executor.map(attempt, range(threads)))

    authorised = [result for result in results if result.decision.authorised]
    denied = [result for result in results if not result.decision.authorised]
    assert len(authorised) == max_uses
    assert len(denied) == threads - max_uses
    assert all(result.decision.reason is DenialReason.USAGE_LIMIT_REACHED for result in denied)
    assert all(result.decision.reason is not DenialReason.ENGINE_UNAVAILABLE for result in results)

    loaded = engine.get_credential(issued.credential.id)
    assert loaded is not None
    assert loaded.use_count == max_uses
    audit = engine.list_audit_events(credential_id=issued.credential.id, limit=threads)
    assert len(audit) == threads
    assert sum(1 for event in audit if event.authorised) == max_uses


def test_engine_fails_closed_when_database_unavailable(tmp_path: Path) -> None:
    # A directory path cannot be opened as a SQLite database.
    engine = CredentialEngine(Database(tmp_path), timezone="Asia/Bangkok", clock=FixedClock())
    token = "a" * 64

    decision = engine.evaluate(token)
    assert decision.authorised is False
    assert decision.reason is DenialReason.ENGINE_UNAVAILABLE
    assert decision.credential is None
    assert len(decision.fingerprint) == 12

    redemption = engine.redeem(token)
    assert redemption.decision.authorised is False
    assert redemption.decision.reason is DenialReason.ENGINE_UNAVAILABLE
    assert redemption.audit_event_id is None
    assert redemption.remaining_uses is None

    with pytest.raises(CredentialStoreError):
        create_permanent(engine)
    with pytest.raises(CredentialStoreError):
        engine.get_credential("id")
    with pytest.raises(CredentialStoreError):
        engine.list_credentials()
    with pytest.raises(CredentialStoreError):
        engine.revoke_credential("id")
    with pytest.raises(CredentialStoreError):
        engine.list_audit_events()


def test_audit_retention_pruning(tmp_path: Path) -> None:
    engine, clock = make_engine(tmp_path)
    issued = create_permanent(engine)
    token = issued.credential.token_hash
    engine.redeem(token, at=T0)
    clock.advance(days=10)
    engine.redeem(token)

    removed = engine.prune_audit_events(90, at=T0 + timedelta(days=100))
    assert removed == 1
    remaining = engine.list_audit_events()
    assert len(remaining) == 1
    assert remaining[0].timestamp == T0 + timedelta(days=10)

    assert engine.prune_audit_events(90, at=T0 + timedelta(days=101)) == 1
    assert engine.list_audit_events() == []
    with pytest.raises(CredentialValidationError):
        engine.prune_audit_events(0)
    with pytest.raises(CredentialValidationError):
        engine.prune_audit_events(True)  # type: ignore[arg-type]


def test_invalid_token_factory_fails_without_inserting(tmp_path: Path) -> None:
    engine, _clock = make_engine(tmp_path, token_factory=lambda: "short")

    with pytest.raises(CredentialValidationError):
        create_permanent(engine)
    assert engine.list_credentials() == []


def test_record_denial_and_audit_summary(tmp_path: Path) -> None:
    engine, clock = make_engine(tmp_path)
    issued = create_permanent(engine)
    token = issued.credential.token_hash

    denial = engine.record_denial(
        token,
        DenialReason.REVOKED,
        at=T0,
        credential=issued.credential,
    )
    assert denial.authorised is False
    assert denial.denial_reason is DenialReason.REVOKED
    assert denial.credential_id == issued.credential.id

    unknown = engine.record_denial(
        "b" * 64,
        DenialReason.UNKNOWN_CREDENTIAL,
        at=T0,
    )
    assert unknown.credential_id is None

    clock.advance(minutes=1)
    redemption = engine.redeem(token)
    assert redemption.audit_event_id is not None
    assert engine.get_audit_event(redemption.audit_event_id) is not None
    assert engine.get_audit_event(999999) is None

    summary = engine.audit_summary()
    assert summary.total_authorised == 1
    assert summary.total_denied == 2
    assert summary.last_authorised_at == T0 + timedelta(minutes=1)
    assert summary.last_denied_at == T0
    with pytest.raises(CredentialValidationError):
        engine.record_denial(token, "revoked")  # type: ignore[arg-type]


def test_unrevoke_rename_notes_and_increase_max_uses(tmp_path: Path) -> None:
    engine, _clock = make_engine(tmp_path)
    issued = engine.create_credential(
        name="Visitor",
        credential_type=CredentialType.LIMITED_USE,
        max_uses=2,
        notes="old remark",
    )
    credential_id = issued.credential.id

    renamed = engine.rename_credential(credential_id, "  New Name  ")
    assert renamed.name == "New Name"
    assert renamed.token_hash == issued.credential.token_hash

    noted = engine.update_notes(credential_id, "  updated remark  ")
    assert noted.notes == "updated remark"

    raised = engine.update_max_uses(credential_id, 5)
    assert raised.max_uses == 5
    assert engine.update_max_uses(credential_id, 5).max_uses == 5

    with pytest.raises(CredentialValidationError, match="not be lower"):
        engine.update_max_uses(credential_id, 4)
    with pytest.raises(CredentialValidationError, match="positive integer"):
        engine.update_max_uses(credential_id, 0)
    with pytest.raises(CredentialValidationError, match="positive integer"):
        engine.update_max_uses(credential_id, True)

    revoked = engine.revoke_credential(credential_id)
    assert revoked.revoked_at is not None
    assert engine.evaluate(issued.credential.token_hash).reason is DenialReason.REVOKED

    restored = engine.unrevoke_credential(credential_id)
    assert restored.revoked_at is None
    assert restored.name == "New Name"
    assert restored.notes == "updated remark"
    assert restored.max_uses == 5
    assert engine.evaluate(issued.credential.token_hash).authorised is True
    assert engine.unrevoke_credential(credential_id).revoked_at is None

    with pytest.raises(CredentialNotFoundError):
        engine.unrevoke_credential("missing")
    with pytest.raises(CredentialNotFoundError):
        engine.rename_credential("missing", "Name")
    with pytest.raises(CredentialNotFoundError):
        engine.update_notes("missing", "notes")
    with pytest.raises(CredentialNotFoundError):
        engine.update_max_uses("missing", 1)


def test_credential_modification_validation_errors(tmp_path: Path) -> None:
    engine, _clock = make_engine(tmp_path)
    permanent = engine.create_credential(name="Permanent", credential_type=CredentialType.PERMANENT)
    single = engine.create_credential(name="Single", credential_type=CredentialType.SINGLE_USE)

    with pytest.raises(CredentialValidationError, match="name must not be empty"):
        engine.rename_credential(permanent.credential.id, "  ")
    with pytest.raises(CredentialValidationError, match="at most 2000"):
        engine.update_notes(permanent.credential.id, "x" * 2001)
    with pytest.raises(CredentialValidationError, match="does not have a usage limit"):
        engine.update_max_uses(permanent.credential.id, 2)
    with pytest.raises(CredentialValidationError, match="single_use"):
        engine.update_max_uses(single.credential.id, 2)

    engine.revoke_credential(permanent.credential.id)
    with pytest.raises(CredentialValidationError, match="revoked credentials"):
        engine.rename_credential(permanent.credential.id, "Renamed")
    with pytest.raises(CredentialValidationError, match="revoked credentials"):
        engine.update_notes(permanent.credential.id, "notes")
    limited = engine.create_credential(
        name="Limited", credential_type=CredentialType.LIMITED_USE, max_uses=2
    )
    revoked_limited = engine.revoke_credential(limited.credential.id)
    assert revoked_limited.revoked_at is not None
    with pytest.raises(CredentialValidationError, match="revoked credentials"):
        engine.update_max_uses(limited.credential.id, 4)
