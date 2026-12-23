# Phase 0 discovery notes

Findings from the actual Schimudt infrastructure, recorded before design and
implementation. Values below were verified on 2026-12-23 unless noted. No
credentials are recorded here.

Checklist (from [ROADMAP.md](../../ROADMAP.md), Phase 0):

- [x] go2rtc configuration inspected; candidate camera streams identified —
  [go2rtc.md](go2rtc.md)
- [x] Home Assistant gate controls identified (entity IDs, open command,
  state/safety signals) — [home-assistant.md](home-assistant.md); commands use
  `cover.open_cover` / `cover.close_cover` on `cover.carport_gate`
- [x] Available hardware decoding capabilities recorded —
  [camera-feasibility.md](camera-feasibility.md)
- [x] Existing identity provider and deployment conventions documented —
  [infrastructure.md](infrastructure.md)
- [ ] QR recognition tested with the actual camera in daylight and at night —
  **waived for v0 by the project owner; assumed to work for v0** in
  [ADR 0002](../../DECISIONS/0002-defer-optical-validation-for-v0.md). This is
  an unverified assumption and remains a risk; see
  [camera-feasibility.md](camera-feasibility.md#optical-validation-status)
- [x] Baseline CPU and memory consumption measured —
  [camera-feasibility.md](camera-feasibility.md#baseline-cpu-and-memory)

## Blockers and risks carried into Phase 1+

1. **Gate interface selected, with state nuance.** Use `cover.carport_gate`
   (`cover.open_cover` for authorised openings; `cover.close_cover` exists for
   manual/other use). Its template guards commands against the contact sensor
   state and calls `script.carport_gate_toggle_once_with_cooldown`; the
   underlying current strategy is an RF toggle and the Tuya controller is
   currently unavailable. State is binary and jumps immediately (opening
   0 → 100%, no gradual closing progress). Never automatically close the gate
   and keep duplicate-scan suppression in the app. See
   [home-assistant.md](home-assistant.md#gate-control-and-state) and
   [ADR 0004](../../DECISIONS/0004-use-carport-gate-cover-for-gate-control.md).
2. **D235 stream chosen for v0, but stream is unstable.** Use
   `tapo_d235_sd` for now per [ADR 0003](../../DECISIONS/0003-use-d235-sd-stream-for-v0.md).
   Startup took 8.8–24.4 s on demand and connections dropped after a few
   seconds in repeated tests; the custom `go2rtc-d235` binary/fork needs
   investigation or replacement in Phase 1.
   See [go2rtc.md](go2rtc.md#observed-stream-behaviour).
3. **Optical recognition is unverified.** Physical tests with a phone/laptop
   display did not decode; printed cards have not been tested yet. Phase 1
   dry-run validation is required before physical actuation; phone display
   validation is still required by ROADMAP §4/§12.
4. **Hardware decoding is unavailable on the scanner VM.** The Proxmox host
   exposes an Intel UHD 630 iGPU, but VM 100 (`eich-portainer`) has no
   `/dev/dri` passthrough. Software decode was comfortably within resource
   targets in baseline measurements.
5. **Security finding: go2rtc API exposure.** `http://10.1.2.96:1984/api/config`
   is reachable on the LAN without authentication and returned upstream camera
   URLs containing credentials. This is existing infrastructure and was not
   modified; restrict access/rotate credentials with approval before exposing
   anything wider. Do not copy its output into tickets/docs.
6. **OIDC client not created.** No `schimudtaccess` client/group exists yet.
   Follow the existing mySchimudt helper/runbook (see
   [infrastructure.md](infrastructure.md#identity-provider-and-authentication)).
7. **No changes were made to go2rtc, Home Assistant, the IdP, or the gate.**
   Physical gate actuation remains disabled and unapproved.
