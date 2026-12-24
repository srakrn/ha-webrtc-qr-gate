# Home Assistant and MQTT integration

Status: Phase 3 implemented; MQTT requires broker connection settings and
credentials created with approval. Physical gate actuation remains disabled by
default and unapproved.

## Gate control adapter

Discovery found `cover.carport_gate` as the state-guarded template cover for
both commands and state (ADR 0004). `HomeAssistantGateController` calls only:

- `GET /api/states/<SCHIMUDTACCESS_HA_GATE_STATE_ENTITY_ID>` for state.
- `POST /api/services/cover/open_cover` with the configured gate entity for
  authorised openings.

It never calls close or toggle, never retries, and maps command submission
(`submitted`), explicit HTTP rejection (`failed`) and uncertain timeout/5xx/
transport outcomes (`ambiguous`) separately. Physical confirmation is tracked
as an asynchronous state poll (`gate_confirmed_at`) distinct from command
submission.

Required settings when `dry_run=false` and `gate_controller=home_assistant`:

- `SCHIMUDTACCESS_HA_URL`
- `SCHIMUDTACCESS_HA_TOKEN` (least-privilege token, stored as `SecretStr`)
- `SCHIMUDTACCESS_HA_GATE_ENTITY_ID=cover.carport_gate`
- `SCHIMUDTACCESS_HA_GATE_STATE_ENTITY_ID=cover.carport_gate`
- `SCHIMUDTACCESS_HA_VERIFY_TLS=true`
- `SCHIMUDTACCESS_HA_TIMEOUT_SECONDS=5`

If the HA controller is selected with incomplete configuration it fails closed
(state unavailable, no commands). `gate_controller` defaults to `mock`, which
never touches hardware. Do not enable physical actuation without approval.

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
| Last confirmed gate opening | sensor (timestamp) | `<prefix>/last_gate_confirmed` |
| Scanner enabled | switch | `<prefix>/scanner/enabled` |

Switch command topic: `<prefix>/scanner/enabled/set` with `ON`/`OFF` to enable
or disable the scanner supervisor. Invalid payloads are ignored. A combined
JSON status snapshot is also retained at `<prefix>/status`.

## Structured access events

Every active access decision publishes JSON (not retained) on
`<prefix>/event/access`; asynchronous gate confirmations publish on
`<prefix>/event/gate`. Example fields:

```json
{
  "audit_event_id": 42,
  "timestamp": "2026-12-23T09:00:00.000000+00:00",
  "credential_id": "…",
  "credential_name": "Visitor",
  "access_point": "carport_gate",
  "authorised": true,
  "denial_reason": null,
  "gate_command_result": "submitted",
  "gate_confirmed_at": null,
  "gate_confirmation": false
}
```

Raw credential tokens and QR payloads are never published. Home Assistant
unavailability or MQTT disconnects never queue or replay gate-opening commands.
