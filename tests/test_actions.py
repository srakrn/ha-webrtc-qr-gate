from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from schimudtaccess.actions import (
    ActionSetInUseError,
    ActionSetStore,
    ActionValidationError,
)
from schimudtaccess.credentials import CredentialEngine, CredentialType, DenialReason
from schimudtaccess.db import Database

T0 = datetime(2026, 12, 23, 9, 0, tzinfo=UTC)


def make_store(tmp_path: Path) -> tuple[ActionSetStore, CredentialEngine]:
    database = Database(tmp_path / "state.db")
    database.migrate()
    return (
        ActionSetStore(database, clock=lambda: T0),
        CredentialEngine(database, clock=lambda: T0),
    )


def test_action_set_crud_order_and_plan_resolution(tmp_path: Path) -> None:
    store, _engine = make_store(tmp_path)
    created = store.create_set(
        name="Carport entry",
        cooldown_seconds=30,
        automations=["automation.announce_visitor", "automation.open_carport"],
    )
    assert created.name == "Carport entry"
    assert created.enabled is True
    assert created.automations == (
        "automation.announce_visitor",
        "automation.open_carport",
    )
    plan = store.resolve_plan(created.id)
    assert plan is not None
    assert [action.automation for action in plan.actions] == list(created.automations)

    updated = store.update_set(
        created.id,
        name="Carport visitor",
        cooldown_seconds=12.5,
        automations=["automation.other"],
        enabled=False,
    )
    assert updated.cooldown_seconds == 12.5
    assert updated.enabled is False
    assert store.resolve_plan(created.id) is None

    store.delete_set(created.id)
    assert store.get_set(created.id) is None


@pytest.mark.parametrize(
    ("name", "cooldown", "automations"),
    [
        ("", 30, ["automation.a"]),
        ("bad/name", 30, ["automation.a"]),
        ("Entry", 0, ["automation.a"]),
        ("Entry", 86401, ["automation.a"]),
        ("Entry", 30, []),
        ("Entry", 30, ["light.kitchen"]),
        ("Entry", 30, ["automation.Bad"]),
        ("Entry", 30, ["automation.a", "automation.a"]),
    ],
)
def test_action_set_validation(
    tmp_path: Path, name: str, cooldown: float, automations: list[str]
) -> None:
    store, _engine = make_store(tmp_path)
    with pytest.raises(ActionValidationError):
        store.create_set(name=name, cooldown_seconds=cooldown, automations=automations)


def test_duplicate_name_is_rejected(tmp_path: Path) -> None:
    store, _engine = make_store(tmp_path)
    store.create_set(name="Entry", cooldown_seconds=30, automations=["automation.a"])
    with pytest.raises(ActionValidationError, match="already exists"):
        store.create_set(name="Entry", cooldown_seconds=10, automations=["automation.b"])


def test_referenced_action_set_cannot_be_deleted(tmp_path: Path) -> None:
    store, engine = make_store(tmp_path)
    entry = store.create_set(name="Entry", cooldown_seconds=30, automations=["automation.a"])
    failure = store.create_set(name="Failure", cooldown_seconds=60, automations=["automation.b"])
    credential = engine.create_credential(
        name="Visitor",
        credential_type=CredentialType.PERMANENT,
        action_set_id=entry.id,
    ).credential
    store.set_failure_binding(DenialReason.UNKNOWN_CREDENTIAL, failure.id)

    assert store.references(entry.id).credentials == 1
    assert store.references(failure.id).failure_rule is True
    with pytest.raises(ActionSetInUseError):
        store.delete_set(entry.id)
    with pytest.raises(ActionSetInUseError):
        store.delete_set(failure.id)

    engine.assign_action_set(credential.id, failure.id)
    with pytest.raises(ActionValidationError):
        store.set_failure_binding(DenialReason.EXPIRED, "missing")


def test_failure_bindings_require_enabled_sets_and_clear(tmp_path: Path) -> None:
    store, _engine = make_store(tmp_path)
    entry = store.create_set(name="Entry", cooldown_seconds=30, automations=["automation.a"])
    disabled = store.create_set(
        name="Disabled", cooldown_seconds=30, automations=["automation.b"], enabled=False
    )
    with pytest.raises(ActionValidationError):
        store.set_failure_binding(DenialReason.EXPIRED, disabled.id)
    with pytest.raises(ActionValidationError):
        store.set_failure_binding(DenialReason.ENGINE_UNAVAILABLE, entry.id)

    store.set_failure_binding(DenialReason.UNKNOWN_CREDENTIAL, entry.id)
    assert store.failure_plan(DenialReason.UNKNOWN_CREDENTIAL) is not None
    assert store.failure_bindings()[DenialReason.UNKNOWN_CREDENTIAL].id == entry.id
    assert store.failure_plan(DenialReason.ENGINE_UNAVAILABLE) is None

    store.clear_failure_binding(DenialReason.UNKNOWN_CREDENTIAL)
    assert store.failure_plan(DenialReason.UNKNOWN_CREDENTIAL) is None


def test_generic_qr_binding_requires_enabled_set_and_clears(tmp_path: Path) -> None:
    store, _engine = make_store(tmp_path)
    entry = store.create_set(name="Entry", cooldown_seconds=30, automations=["automation.a"])
    notify = store.create_set(
        name="Notify", cooldown_seconds=60, automations=["automation.notify_generic"]
    )
    disabled = store.create_set(
        name="Disabled", cooldown_seconds=30, automations=["automation.b"], enabled=False
    )
    assert store.generic_qr_binding_id() is None
    assert store.generic_qr_plan() is None

    with pytest.raises(ActionValidationError):
        store.set_generic_qr_binding(disabled.id)
    with pytest.raises(ActionValidationError):
        store.set_generic_qr_binding("missing")

    store.set_generic_qr_binding(notify.id)
    assert store.generic_qr_binding_id() == notify.id
    plan = store.generic_qr_plan()
    assert plan is not None
    assert plan.name == "Notify"
    assert [action.automation for action in plan.actions] == ["automation.notify_generic"]
    assert store.references(notify.id).failure_rule is True
    with pytest.raises(ActionSetInUseError):
        store.delete_set(notify.id)

    store.clear_generic_qr_binding()
    assert store.generic_qr_binding_id() is None
    assert store.generic_qr_plan() is None
    store.delete_set(notify.id)
    assert store.generic_qr_binding_id() is None
    assert store.references(entry.id).failure_rule is False


def test_generic_qr_binding_fails_closed_when_set_is_disabled(tmp_path: Path) -> None:
    store, _engine = make_store(tmp_path)
    notify = store.create_set(
        name="Notify", cooldown_seconds=60, automations=["automation.notify_generic"]
    )
    store.set_generic_qr_binding(notify.id)
    store.update_set(
        notify.id,
        name=notify.name,
        cooldown_seconds=notify.cooldown_seconds,
        automations=list(notify.automations),
        enabled=False,
    )
    assert store.generic_qr_plan() is None


def test_disabling_failure_set_stops_failure_actions(tmp_path: Path) -> None:
    store, _engine = make_store(tmp_path)
    entry = store.create_set(name="Entry", cooldown_seconds=30, automations=["automation.a"])
    store.set_failure_binding(DenialReason.EXPIRED, entry.id)
    store.update_set(
        entry.id,
        name=entry.name,
        cooldown_seconds=30,
        automations=list(entry.automations),
        enabled=False,
    )
    assert store.failure_plan(DenialReason.EXPIRED) is None


def test_dispatch_policy_defaults_updates_and_validation(tmp_path: Path) -> None:
    store, engine = make_store(tmp_path)
    policy = store.dispatch_policy()
    assert policy.failure_action_max_invocations == 10
    assert policy.failure_action_window_seconds == 60.0

    updated = store.update_dispatch_policy(max_invocations=3, window_seconds=12.5)
    assert updated.failure_action_max_invocations == 3
    assert updated.failure_action_window_seconds == 12.5
    persisted = ActionSetStore(engine.database).dispatch_policy()
    assert persisted == updated

    for max_invocations, window_seconds in [
        (0, 60.0),
        (10001, 60.0),
        (True, 60.0),
        (5, 0.0),
        (5, 86401.0),
    ]:
        with pytest.raises(ActionValidationError):
            store.update_dispatch_policy(
                max_invocations=max_invocations,  # type: ignore[arg-type]
                window_seconds=window_seconds,
            )
    assert store.dispatch_policy() == updated


def test_good_qr_default_binding_requires_enabled_set_and_clears(tmp_path: Path) -> None:
    store, _engine = make_store(tmp_path)
    entry = store.create_set(name="Entry", cooldown_seconds=30, automations=["automation.a"])
    fallback = store.create_set(
        name="Fallback", cooldown_seconds=30, automations=["automation.fallback"]
    )
    disabled = store.create_set(
        name="Disabled", cooldown_seconds=30, automations=["automation.b"], enabled=False
    )
    assert store.good_qr_binding_id() is None
    assert store.good_qr_plan() is None

    with pytest.raises(ActionValidationError):
        store.set_good_qr_binding(disabled.id)
    with pytest.raises(ActionValidationError):
        store.set_good_qr_binding("missing")

    store.set_good_qr_binding(fallback.id)
    assert store.good_qr_binding_id() == fallback.id
    plan = store.good_qr_plan()
    assert plan is not None
    assert plan.name == "Fallback"
    assert store.references(fallback.id).default_action is True
    assert store.references(fallback.id).failure_rule is False
    assert store.references(entry.id).default_action is False
    with pytest.raises(ActionSetInUseError):
        store.delete_set(fallback.id)

    store.clear_good_qr_binding()
    assert store.good_qr_binding_id() is None
    assert store.good_qr_plan() is None
    assert store.references(fallback.id).default_action is False
    store.delete_set(fallback.id)


def test_good_qr_default_fails_closed_when_set_is_disabled(tmp_path: Path) -> None:
    store, _engine = make_store(tmp_path)
    fallback = store.create_set(
        name="Fallback", cooldown_seconds=30, automations=["automation.fallback"]
    )
    store.set_good_qr_binding(fallback.id)
    store.update_set(
        fallback.id,
        name=fallback.name,
        cooldown_seconds=fallback.cooldown_seconds,
        automations=list(fallback.automations),
        enabled=False,
    )
    assert store.good_qr_plan() is None
