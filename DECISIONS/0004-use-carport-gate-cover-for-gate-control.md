# 4. Use cover.carport_gate for gate commands and state

Date: 2026-12-23

## Status

Accepted

## Context

Home Assistant's template cover `cover.carport_gate` derives its state from
`binary_sensor.carport_gate_contact_sensor_contact` and defines guarded
`open_cover` and `close_cover` actions. Each action checks the contact sensor
state first (open only when closed; close only when open) and turns on
`script.carport_gate_toggle_once_with_cooldown` (30 s cooldown; current
strategy `Remote` presses the Zigbee RF emitter button). The underlying
physical motor is controlled by a toggle-style remote, but the template cover
provides explicit, state-guarded open/close commands.

The owner confirmed that this entity reports accurate gate status. Known
limitation: there is no gradual position feedback; opening reports 0 → 100%
immediately, and closing likewise may not show gradual percent change.

## Decision

Use `cover.carport_gate` as both the gate command entity and the gate state
entity for v0:
- `cover.open_cover` on `cover.carport_gate` for authorised access openings.
- Pass `cover.carport_gate` as the Home Assistant gate and gate-state entity in
  configuration.
- Treat state as binary open/closed/unknown and do not rely on intermediate
  position percentages.

## Consequences

- The explicit-open requirement is satisfied at the interface level through
  the state-guarded template cover; the existing cooldown and contact-sensor
  guards remain in place.
- The application must still never automatically close the gate (ROADMAP §6)
  and must keep its own duplicate-scan suppression; it should only issue
  `open_cover` on authorised opening events.
- Because the gate state can jump immediately from closed to open (and has no
  gradual closing position), the access controller must record command
  submission separately from confirmed physical state and handle the contact
  sensor transitioning asynchronously.
- If the template cover, underlying script/strategy, or contact sensor changes,
  revalidate this interface.
