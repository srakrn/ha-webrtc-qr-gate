# Home Assistant and MQTT integration

Status: Phase 3 implemented; MQTT requires broker connection settings and
credentials created with approval. Physical gate actuation remains disabled by
default and unapproved.

## Action dispatch adapter

Action sets are configured under **Actions** in the admin web interface, as
described in [actions.md](actions.md). The current action kind triggers one existing Home
Assistant automation through
`POST /api/services/automation/trigger` with `{"entity_id": "automation.<name>"}`.
The bearer token comes from `SCHIMUDTACCESS_HA_TOKEN` (`SecretStr`). Configure
`SCHIMUDTACCESS_HA_URL`, `SCHIMUDTACCESS_HA_VERIFY_TLS=true` and
`SCHIMUDTACCESS_HA_TIMEOUT_SECONDS=5` alongside it.

The service calls each listed action once, in order. HTTP 2xx means Home
Assistant accepted the trigger; 4xx is a rejection; 5xx and transport failures
are ambiguous and are never retried. Once accepted, the automation runs
asynchronously in Home Assistant and its eventual outcome is not visible here.
Automations are trusted operator code and can perform any Home Assistant action,
including closing a gate. The former direct open-only cover adapter and gate
state confirmation polling were removed by ADR 0013. Do not bind an automation
that can open physical access to a failure reason or generic QR notification
that an arbitrary visitor can trigger.

Operators can test the configured connection and a saved action set from the
admin **Actions** page. The connection test makes a read-only `GET /api/`
request. The saved-action test invokes the same `automation.trigger` client
once per automation in order without retries; it bypasses credential usage,
cooldowns, the failure-action budget and the audit ledger, and can cause
physical effects. See [actions.md](actions.md).

## MQTT discovery entities

Set `SCHIMUDTACCESS_MQTT_HOST` to enable MQTT (disabled when empty). Defaults:
port 1883, discovery prefix `homeassistant`, topic prefix `schimudtaccess`,
client ID `schimudtaccess`, publish interval 5 s, optional TLS/username/password.
Availability is published retained on `<prefix>/availability` as `online` with
an LWT `offline`.

Discovery configs are published under
`<discovery_prefix>/<component>/schimudtaccess_<object>/config` for:

| Entity | Component | State topic |
|---|---|---|
| Scanner available | binary_sensor | `<prefix>/scanner/available` |
| Camera stream available | binary_sensor | `<prefix>/camera/stream_available` |
| Scanner processing FPS | sensor | `<prefix>/scanner/fps` |
| Last successful scan | sensor (timestamp) | `<prefix>/last_scan` |
| Last authorised access | sensor (timestamp) | `<prefix>/last_authorised_access` |
| Last denied access | sensor (timestamp) | `<prefix>/last_denied_access` |
| Total successful accesses | sensor | `<prefix>/counters/successful` |
| Total denied accesses | sensor | `<prefix>/counters/denied` |
| Service health | binary_sensor | `<prefix>/service/health` |
| Home Assistant connected | binary_sensor | `<prefix>/home_assistant/connected` |
| Last action dispatch | sensor (timestamp) | `<prefix>/last_action` |
| Last action result | sensor | `<prefix>/last_action_result` |
| Scanner enabled | switch | `<prefix>/scanner/enabled` |

Switch command topic: `<prefix>/scanner/enabled/set` with `ON`/`OFF` to enable
or disable the scanner supervisor. Invalid payloads are ignored. A combined
JSON status snapshot is also retained at `<prefix>/status`.

## Structured access events

Every active access decision and resulting action dispatch publishes JSON (not
retained) on `<prefix>/event/access`. Example fields:

```json
{
  "audit_event_id": 42,
  "timestamp": "2026-12-23T09:00:00.000000+00:00",
  "credential_id": "…",
  "credential_name": "Visitor",
  "authorised": true,
  "denial_reason": null,
  "action_set": "carport_entry",
  "action_result": "accepted",
  "action_results": [
    {"action_id": "open_carport", "result": "accepted", "detail": "trigger accepted"}
  ]
}
```

Raw credential tokens and QR payloads are never published. Home Assistant
unavailability or MQTT disconnects never queue or replay actions.

## Generic QR events

Deduplicated non-credential QR detections publish JSON (not retained) on
`<prefix>/event/generic_qr`. Only a non-reversible fingerprint is included; the
decoded content is never published. Example fields:

```json
{
  "timestamp": "2026-12-23T09:00:00.000000+00:00",
  "qr_fingerprint": "bc9a4521b48b",
  "action_set": "QR notification",
  "action_result": "accepted",
  "action_results": [
    {"action_id": "automation.notify_generic_qr", "result": "accepted", "detail": "trigger accepted"}
  ]
}
```

`action_set` and `action_result` are null when no generic QR notification
action set is bound. A configured action set can also be triggered directly;
see [actions.md](actions.md).
