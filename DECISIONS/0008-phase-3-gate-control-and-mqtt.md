# 8. Phase 3 gate control, access flow and MQTT integration

Date: 2026-12-23

## Status

Accepted

## Context

Phase 3 requires a gate control adapter, gate state and safety checks, and MQTT
events/health entities, tested with a mock gate controller before enabling
physical actuation. Discovery (ADR 0004 and `docs/discovery/home-assistant.md`)
established that `cover.carport_gate` is a state-guarded template cover whose
`cover.open_cover` action only runs when the contact sensor reports closed and
which invokes an existing 30 s cooldown script. `cover.close_cover` exists for
manual/other use and must never be called by SchimudtACCESS. The underlying
remote is a toggle and the Tuya controller is unavailable; no physical gate
actuation is approved.

## Decision

- **Gate adapter boundary.** `schimudtaccess.gate.GateController` exposes
  `get_state()`, `open_gate()`, `health()` and `close()` only; there is no close
  or toggle operation. `HomeAssistantGateController` uses the Home Assistant
  REST API with a least-privilege bearer token, calls only
  `POST /api/services/cover/open_cover` with the configured gate entity, and
  reads state from the configured gate-state entity. State mapping is binary:
  `closed` -> closed; `open`/`opening`/`closing` -> not closed (open);
  `unavailable`/HTTP/network failure -> unavailable; other values -> unknown.
  `MockGateController` provides an in-memory simulated gate for tests and local
  hardware-free runs. `UnavailableGateController` fails closed when the HA
  controller is selected without complete configuration.
- **Default safety posture.** `dry_run=true` remains the default and never
  actuates. `gate_controller` defaults to `mock`; physical Home Assistant
  actuation requires the explicit combination `dry_run=false` and
  `gate_controller=home_assistant` plus complete HA URL/token/entity
  configuration. No physical actuation is run or approved in this phase.
- **Access flow.** `AccessController` handles scanner candidates in this order:
  in dry-run, non-mutating `evaluate()` logging only; otherwise `evaluate()`,
  audit denied validation results, require gate state exactly `closed` (deny
  `gate_not_closed`, `gate_state_unknown`, `gate_state_unavailable` without
  consuming usage), atomically `redeem()`, issue exactly one explicit open
  command, record the command result, and attempt physical confirmation. Any
  gate-state read failure or adapter exception denies/fails closed; a command
  exception after redemption is recorded as `ambiguous`. Commands are never
  queued or retried. Usage reserved for a failed/ambiguous command is not
  refunded, keeping single-use credentials conservative. Confirmation polls
  gate state asynchronously until `gate_confirmation_timeout_seconds` and
  updates the audit row's `gate_confirmed_at` and runtime state separately from
  `gate_command_result` (submitted/failed/ambiguous). Migration 0002 extends
  audit denial reasons for gate safety denials.
- **Runtime state.** A thread-safe `RuntimeState` tracks scanner running/status,
  camera stream availability, measured scanner FPS, last successful scan,
  authorised/denied totals and timestamps, last confirmed gate opening, HA
  connectivity and service health. The scanner worker reports session/frame/
  candidate lifecycle events to an optional observer; `ScannerSupervisor` owns
  the embedded worker thread and advisory lock and supports runtime
  enable/disable.
- **MQTT integration.** Optional when `mqtt_host` is empty. `MqttPublisher`
  uses `paho-mqtt` with reconnect handling, LWT/availability topic, Home
  Assistant discovery configs, retained state topics and a periodic
  `StatusReporter`. Entities cover scanner availability, camera stream
  availability, scanner FPS, last successful scan, last authorised/denied
  access, total successful/denied accesses, service health, HA connectivity,
  last confirmed gate opening and a scanner enable/disable switch. The switch
  command topic controls the scanner supervisor. Structured access events are
  published as JSON on `<prefix>/event/access` (and confirmation updates on
  `<prefix>/event/gate`) containing credential ID/name, access point, result,
  denial reason, gate command result and confirmation time; never raw tokens
  or payloads. MQTT outages do not queue gate commands.

## Consequences

- Physical actuation is still disabled by default and unapproved; a mock gate
  path and fake HTTP tests verify the flow without touching the real gate.
- `httpx`, `paho-mqtt` and `tzdata` become runtime dependencies (`tzdata` keeps
  `zoneinfo` working in slim container images).
- The existing HA template cover and cooldown script remain the physical safety
  layer; revalidate if entity IDs, template logic or strategy change.
- MQTT broker credentials and discovery integration still require an approved
  deployment configuration; MQTT publishing is best-effort during broker
  outages. Rate limiting, soak/failure-injection testing and recovery docs
  remain for Phase 5.
