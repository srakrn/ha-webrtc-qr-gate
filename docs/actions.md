# Configured actions

A scan never chooses an effect from its QR payload. The server validates the
credential, resolves its configured action set, and invokes each action once.
Action definitions live in a trusted TOML file read by the service.

```toml
version = 1

[actions.open_carport]
kind = "ha_automation"
automation = "automation.open_carport"

[action_sets.carport_entry]
cooldown_seconds = 30
actions = ["open_carport"]

[actions.announce_unknown]
kind = "ha_automation"
automation = "automation.announce_unknown"

[action_sets.unmatched]
cooldown_seconds = 60
actions = ["announce_unknown"]

[failures]
unknown_credential = "unmatched"
```

Only the `ha_automation` action kind is currently available. It calls Home
Assistant's `automation.trigger` service once. A successful dispatch means Home
Assistant accepted the trigger, not that the automation's subsequent work
succeeded. Automations can contain any Home Assistant action, including closing
a cover, so operators must keep physical safety logic in the automation.

## Action sets and failure rules

- Every credential references one action set by name. Credentials cannot be
  created in the admin UI when the set is absent from the active configuration.
- An action set has one or more actions and a `cooldown_seconds` value.
- Actions run in listed order. A rejected or ambiguous action stops later actions
  in that set; they are recorded as skipped. Nothing is retried.
- Failure rules map a credential denial reason to an action set. Supported
  reasons are `unknown_credential`, `revoked`, `not_yet_valid`, `expired`,
  `usage_limit_reached`, `access_point_not_permitted`, `outside_schedule`, and
  `action_set_unavailable`. System failures such as an unavailable database are
  not routed to actions and fail closed.
- Unrelated QR content is ignored. A failure action only runs for a
  syntactically valid SchimudtACCESS credential that cannot be authorised.

## Cooldowns

The cooldown key is the credential fingerprint, not its display position. The
claim is committed in SQLite before usage is reserved or an action is called.
It survives restarts and is independent of action-set edits. A second scan of
the same credential is suppressed without consuming a use or writing another
denial while its cooldown or in-flight claim is active.

`SCHIMUDTACCESS_DISPATCH_IN_FLIGHT_SECONDS` is a crash safety lease. A finished
dispatch releases its in-flight claim immediately; its remaining cooldown stays.
The service does not automatically retry an action after failure, timeout,
ambiguous transport result, or restart. Audit rows record each action's
`pending`, `accepted`, `rejected`, `ambiguous`, or `skipped` state in
`action_attempts` and `action_dispatches`.

## Reloading

Set `SCHIMUDTACCESS_ACTIONS_CONFIG_PATH` to the file. A changed file is validated
and swapped in atomically when next accessed. An invalid edit leaves the previous
configuration active and shows an error on the credential-creation page and in
logs. A scan already in progress keeps the action set it started with. Removing
an action set makes new scans with credentials referencing it fail closed without
consuming a use.

## Dry run

With `SCHIMUDTACCESS_DRY_RUN=true`, credentials are evaluated and logged but no
cooldown is claimed, usage is reserved, or action is dispatched.
