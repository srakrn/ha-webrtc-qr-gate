# 0015 — Bound failure-action invocations with a persistent global budget

Date: 2026-12-24
Status: Accepted

## Context

Per-credential cooldowns prevent repeated scans of the same code, and duplicate
suppression prevents frame-rate repeats. Neither bounds someone who generates
unique syntactically valid credentials: each fingerprint gets its own cooldown
and can invoke a configured failure action. Warning administrators not to bind
physical access is useful but not a technical control.

## Decision

Failure-action dispatches consume a persistent global invocation budget stored
in SQLite, separate from per-credential claims and successful authorized
dispatches. The cost of a dispatch is its number of automations. It is reserved
atomically before any call; if the full cost does not fit, no automation in the
set is called. The budget is configured in automation invocations per fixed
window via `SCHIMUDTACCESS_FAILURE_ACTION_MAX_INVOCATIONS` and
`SCHIMUDTACCESS_FAILURE_ACTION_WINDOW_SECONDS`, defaulting to 10 per 60 seconds.

The window state survives restarts. Consumed budget is not refunded on action
failure, ambiguity, ledger failure or stop. Budget exhaustion leaves the normal
denial and audit trail intact, records each withheld attempt as `throttled` in
the dispatch ledger and audit summary, logs a warning and publishes `throttled`
as the event/status result for alerting. A budget read or write failure fails
closed and suppresses the action.

## Consequences

An attacker can cause at most the configured number of failure automation
invocations per window regardless of how many unique fake credentials are
presented. Legitimate failure actions may be delayed after exhaustion; this is
preferred to unbounded physical effects. The budget is global, not per action
set, so adding more failure sets does not multiply it.
