# Configured actions

A scan never chooses an effect from its QR payload. The server validates the
credential, looks up its action set in SQLite, and invokes each configured
automation once. Action sets, cooldowns and failure actions are managed in the
admin interface under **Actions**; there is no configuration file or access
point concept.

## Action sets

An action set has a name, a cooldown in seconds, an enabled flag and an ordered
list of Home Assistant automation entity IDs (`automation.<lowercase_name>`).
The first enabled set can be assigned when issuing a credential and changed
later from the credential page without reissuing its QR code.

Only `ha_automation` is currently supported internally. It calls Home
Assistant's `automation.trigger` service once. A successful dispatch means Home
Assistant accepted the trigger, not that the automation's subsequent work
succeeded. Automations can contain any Home Assistant action, including closing
a cover, so physical safety logic remains in the automation.

Actions run in listed order. A rejected or ambiguous action stops later actions
in that set; they are recorded as skipped. Nothing is retried or rolled back.

A disabled or missing set makes affected scans fail with
`action_set_unavailable` without consuming a credential use. A set still
referenced by a credential or failure rule cannot be deleted; disable it or
change those references first. Editing a set affects the next scan. A scan
already dispatching keeps the action snapshot it started with, and editing a
set never clears an active cooldown.

## Failure actions

The Actions page maps credential denial reasons to an optional enabled action
set. Supported reasons are `unknown_credential`, `revoked`, `not_yet_valid`,
`expired`, `usage_limit_reached`, `outside_schedule`, and
`action_set_unavailable`. System failures such as an unavailable database are
never routed to actions and fail closed. Unrelated QR content is ignored; a
failure action only runs for a syntactically valid SchimudtAccess credential
that cannot be authorised.

Anyone can present a valid-looking credential, so the failure binding page
warns against choosing an automation that can open physical access.

Per-credential cooldowns do not bound an attacker who generates unique
valid-looking credentials. Failure-action invocations therefore also share a
persistent global budget, configured in the **Failure-action budget** section
of **Actions**: a maximum number of automation invocations per window in
seconds (defaults: 10 per 60 seconds). A dispatch is
charged for every automation it would invoke; if it does not fit, none of its
automations are called. The denial, audit row, event and ledger record remain,
with result `throttled`. The budget survives restarts, is never refunded, and
is not cleared by per-credential cooldowns, action-set edits or budget-policy
changes. Budget
exhaustion is logged at warning level and visible as the last action result.
Successful authorised dispatches do not consume this budget.

## Cooldowns

The cooldown key is the credential fingerprint. The claim is committed in
SQLite before usage is reserved or an action is called. It survives restarts
and is independent of action-set edits. A second scan of the same credential is
suppressed without consuming a use or writing another denial while its cooldown
or in-flight claim is active.

`SCHIMUDTACCESS_DISPATCH_IN_FLIGHT_SECONDS` is a crash safety lease. A finished
dispatch releases its in-flight claim immediately; its remaining cooldown stays.
The service does not automatically retry an action after failure, timeout,
ambiguous transport result, or restart. Audit rows retain the action set name
and each attempt's `pending`, `accepted`, `rejected`, `ambiguous`, or `skipped`
state in `action_dispatches` and `action_attempts`.

## Testing from the admin interface

The **Actions** page includes a **Home Assistant connection** check that sends
a read-only authenticated `GET /api/` to the configured Home Assistant URL and
reports whether the deployment settings are missing, accepted, rejected or
unreachable. It does not trigger an automation and updates the dashboard's
Home Assistant connectivity status. The check uses the same URL, bearer token,
TLS verification and timeout settings as real dispatches.

Each saved action set has a **Test saved action** button on its detail page.
An explicit test triggers the saved automations once, in order, stopping after
the first rejected or ambiguous result; later actions are shown as not
attempted and nothing is retried. It uses the real dispatch client and can
physically open or close access immediately, even when the set is disabled or
the service is in dry-run mode. A test does not consume credential uses,
cooldowns or the failure-action budget, and it does not create audit events,
dispatch-ledger rows or MQTT access events. Both tests require admin
authentication and CSRF validation.

## Dry run

With `SCHIMUDTACCESS_DRY_RUN=true`, credentials are evaluated and logged but no
cooldown is claimed, usage is reserved, or action is dispatched.
