# 0013 — Configurable scan actions and persistent cooldowns

Date: 2026-12-24
Status: Accepted
Supersedes: gate-specific action flow in ADRs 0004 and 0008

## Context

The access flow assumed every authorised scan opened one configured gate and
waited for that cover's state to confirm it. Scans should instead be able to
start different Home Assistant automations, including a configurable response
to a recognised credential that matches no grant. Repeated presentation of the
same QR code, including across service restarts, must not dispatch again within
a configured cooldown.

## Decision

- A trusted TOML file declares actions, action sets and failure bindings.
  Initially the only action kind triggers one Home Assistant automation through
  `automation.trigger`. Generic service calls are not exposed.
- Credentials reference an action set by name. Action definitions never travel
  in the QR payload. The active action set is resolved server-side and pinned
  for a scan before dispatch.
- Action sets are ordered and dispatched at most once. On a rejection or
  ambiguous result, later actions are skipped. There is no retry, rollback or
  automatic close.
- Failed credentials can map to action sets by denial reason. Unrelated QR
  content remains ignored; only syntactically valid SchimudtAccess credentials
  can reach the failure mapping. Engine/storage unavailability fails closed and
  does not dispatch.
- A SQLite claim keyed by the full credential hash records cooldown and
  in-flight state. It is acquired atomically before usage redemption and action
  invocation. Suppressed scans do not consume a use, record a denial or run a
  failure action. Cooldowns persist across restarts and are not cleared by a
  configuration reload.
- Every dispatch intent and per-action result is recorded in
  `action_dispatches` / `action_attempts`. A crash leaves pending work visible.
- The action configuration is validated as a whole and reloaded atomically on
  file change. Invalid edits keep the previous valid configuration; removed
  sets cause affected credentials to fail closed without consuming usage.

## Consequences

The service no longer knows whether a physical gate opened. It records that
Home Assistant accepted an automation trigger, not what that automation did.
Automations are trusted operator code and can perform any Home Assistant action,
so the earlier open-only guarantee does not extend through an automation.
Direct gate opening, state checks and confirmation polling are removed.

Credentials still retain access-point permissions and schedules; those decide
whether the credential is authorised. The action set decides what happens after
that decision. Configuration authors remain responsible for not binding a
physical-access automation to a failure reason that an arbitrary visitor can
trigger.
