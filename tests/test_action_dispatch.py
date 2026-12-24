from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from schimudtaccess.action_dispatch import (
    ActionDispatcher,
    ActionResult,
    CooldownStore,
    DispatchLedger,
    HttpAutomationClient,
    TriggerOutcome,
)
from schimudtaccess.actions import ActionPlan, AutomationAction
from schimudtaccess.config import Settings
from schimudtaccess.db import Database

T0 = datetime(2026, 12, 23, 9, 0, tzinfo=UTC)


def make_plan(*automations: str, cooldown: float = 30.0) -> ActionPlan:
    return ActionPlan(
        id="set-1",
        name="test",
        cooldown_seconds=cooldown,
        actions=tuple(
            AutomationAction(id=f"action-{index}", automation=automation)
            for index, automation in enumerate(automations, start=1)
        ),
    )


def test_http_client_triggers_automation_once_with_bearer_token() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=[])

    client = httpx.Client(transport=httpx.MockTransport(handler))
    automation = HttpAutomationClient(
        Settings(
            _env_file=None,
            ha_url="https://ha.example.test",
            ha_token="secret-token",
        ),
        client=client,
    )
    outcome = automation.trigger("automation.open_carport")

    assert outcome.result is ActionResult.ACCEPTED
    assert len(requests) == 1
    assert requests[0].url == "https://ha.example.test/api/services/automation/trigger"
    assert requests[0].headers["authorization"] == "Bearer secret-token"
    assert requests[0].content == b'{"entity_id":"automation.open_carport"}'


def test_http_client_classifies_rejections_and_transport_failures_without_retry() -> None:
    for status, expected in [
        (400, ActionResult.REJECTED),
        (404, ActionResult.REJECTED),
        (500, ActionResult.AMBIGUOUS),
        (503, ActionResult.AMBIGUOUS),
    ]:
        calls = 0

        def handler(_request: httpx.Request, code: int = status) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(code)

        automation = HttpAutomationClient(
            Settings(_env_file=None, ha_url="https://ha.test", ha_token="token"),
            client=httpx.Client(transport=httpx.MockTransport(handler)),
        )
        assert automation.trigger("automation.test").result is expected
        assert calls == 1


def test_unconfigured_home_assistant_never_makes_a_request() -> None:
    outcome = HttpAutomationClient(Settings(_env_file=None)).trigger("automation.test")
    assert outcome.result is ActionResult.REJECTED
    assert "not configured" in outcome.detail


class FakeClient:
    def __init__(self, outcomes: list[TriggerOutcome]) -> None:
        self.outcomes = list(outcomes)
        self.calls: list[str] = []

    def trigger(self, automation: str) -> TriggerOutcome:
        self.calls.append(automation)
        return self.outcomes.pop(0)


def test_dispatcher_stops_after_first_failure_and_persists_all_attempts(tmp_path: Path) -> None:
    database = Database(tmp_path / "state.db")
    database.migrate()
    ledger = DispatchLedger(database)
    client = FakeClient(
        [
            TriggerOutcome(ActionResult.ACCEPTED, "trigger accepted", True),
            TriggerOutcome(ActionResult.AMBIGUOUS, "timeout; not retried", False),
            TriggerOutcome(ActionResult.ACCEPTED, "must not run", True),
        ]
    )
    dispatcher = ActionDispatcher(client=client, ledger=ledger)
    plan = make_plan("automation.one", "automation.two", "automation.three")

    report = dispatcher.dispatch(
        plan,
        audit_event_id=None,
        credential_fingerprint="a" * 12,
        at=T0,
    )

    assert report.result is ActionResult.AMBIGUOUS
    assert [attempt.result for attempt in report.attempts] == [
        ActionResult.ACCEPTED,
        ActionResult.AMBIGUOUS,
        ActionResult.SKIPPED,
    ]
    assert client.calls == ["automation.one", "automation.two"]
    assert report.ha_reachable is False
    with database.connection() as conn:
        rows = conn.execute(
            "SELECT action_id, result, detail FROM action_attempts ORDER BY position"
        ).fetchall()
    assert [row["result"] for row in rows] == ["accepted", "ambiguous", "skipped"]
    assert "not retried" in rows[1]["detail"]


def test_cooldown_blocks_concurrent_and_repeated_claims_until_expiry(tmp_path: Path) -> None:
    database = Database(tmp_path / "state.db")
    database.migrate()
    store = CooldownStore(database)
    token_hash = "a" * 64

    first = store.claim(token_hash, now=T0, cooldown_seconds=30, in_flight_seconds=5)
    assert first is not None
    assert store.claim(token_hash, now=T0, cooldown_seconds=30, in_flight_seconds=5) is None
    assert (
        store.claim(
            token_hash, now=T0 + timedelta(seconds=29), cooldown_seconds=30, in_flight_seconds=5
        )
        is None
    )
    assert (
        store.claim(
            token_hash, now=T0 + timedelta(seconds=30), cooldown_seconds=30, in_flight_seconds=5
        )
        is not None
    )


def test_finishing_claim_keeps_cooldown_but_allows_after_long_action_ends(tmp_path: Path) -> None:
    database = Database(tmp_path / "state.db")
    database.migrate()
    store = CooldownStore(database)
    token_hash = "b" * 64

    claim = store.claim(token_hash, now=T0, cooldown_seconds=5, in_flight_seconds=60)
    assert claim is not None
    assert (
        store.claim(
            token_hash, now=T0 + timedelta(seconds=10), cooldown_seconds=5, in_flight_seconds=60
        )
        is None
    )
    store.finish(token_hash, claim)
    assert (
        store.claim(
            token_hash, now=T0 + timedelta(seconds=10), cooldown_seconds=5, in_flight_seconds=60
        )
        is not None
    )


def test_failure_action_budget_is_atomic_costed_and_persistent(tmp_path: Path) -> None:
    from schimudtaccess.action_dispatch import FailureActionBudget

    database = Database(tmp_path / "state.db")
    database.migrate()
    budget = FailureActionBudget(database)

    assert budget.consume(cost=2, limit=5, window_seconds=60, now=T0) is True
    assert budget.consume(cost=2, limit=5, window_seconds=60, now=T0) is True
    assert budget.consume(cost=2, limit=5, window_seconds=60, now=T0) is False
    assert (
        FailureActionBudget(database).consume(
            cost=2, limit=5, window_seconds=60, now=T0 + timedelta(seconds=59)
        )
        is False
    )
    assert (
        budget.consume(cost=2, limit=5, window_seconds=60, now=T0 + timedelta(seconds=60)) is True
    )
    assert budget.consume(cost=6, limit=5, window_seconds=60, now=T0) is False


def test_http_client_checks_connection_with_read_only_get() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, text="API running.")

    client = httpx.Client(transport=httpx.MockTransport(handler))
    automation = HttpAutomationClient(
        Settings(_env_file=None, ha_url="https://ha.example.test/", ha_token="secret-token"),
        client=client,
    )
    outcome = automation.check_connection()

    assert outcome.result is ActionResult.ACCEPTED
    assert outcome.ha_reachable is True
    assert len(requests) == 1
    assert requests[0].method == "GET"
    assert requests[0].url == "https://ha.example.test/api/"
    assert requests[0].headers["authorization"] == "Bearer secret-token"


def test_http_client_check_connection_classifies_errors() -> None:
    for status, expected in [
        (401, ActionResult.REJECTED),
        (403, ActionResult.REJECTED),
        (404, ActionResult.REJECTED),
        (500, ActionResult.AMBIGUOUS),
        (503, ActionResult.AMBIGUOUS),
    ]:
        calls = 0

        def handler(_request: httpx.Request, code: int = status) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(code)

        automation = HttpAutomationClient(
            Settings(_env_file=None, ha_url="https://ha.test", ha_token="token"),
            client=httpx.Client(transport=httpx.MockTransport(handler)),
        )
        assert automation.check_connection().result is expected
        assert calls == 1


def test_unconfigured_home_assistant_connection_check_makes_no_request() -> None:
    outcome = HttpAutomationClient(Settings(_env_file=None)).check_connection()
    assert outcome.result is ActionResult.REJECTED
    assert "not configured" in outcome.detail
    assert outcome.ha_reachable is None


def test_dispatcher_test_plan_trigger_outcomes_without_ledger_or_retry(tmp_path: Path) -> None:
    database = Database(tmp_path / "state.db")
    database.migrate()
    ledger = DispatchLedger(database)
    client = FakeClient(
        [
            TriggerOutcome(ActionResult.ACCEPTED, "trigger accepted", True),
            TriggerOutcome(ActionResult.REJECTED, "rejected with HTTP 400", True),
            TriggerOutcome(ActionResult.ACCEPTED, "must not run", True),
        ]
    )
    dispatcher = ActionDispatcher(client=client, ledger=ledger)
    plan = make_plan("automation.one", "automation.two", "automation.three")

    report = dispatcher.test_plan(plan)

    assert [attempt.result for attempt in report.attempts] == [
        ActionResult.ACCEPTED,
        ActionResult.REJECTED,
        ActionResult.SKIPPED,
    ]
    assert report.result is ActionResult.REJECTED
    assert client.calls == ["automation.one", "automation.two"]
    with database.connection() as conn:
        assert conn.execute("SELECT COUNT(*) FROM action_dispatches").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM action_attempts").fetchone()[0] == 0
