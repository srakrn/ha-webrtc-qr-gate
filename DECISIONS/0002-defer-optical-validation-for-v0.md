# 2. Defer optical validation for v0

Date: 2026-12-23

## Status

Accepted

## Context

ROADMAP §11 Phase 0 requires validating QR recognition with the actual Tapo
D235 camera in daylight and at night before proceeding to full development, and
states not to proceed to full development until optical feasibility is
established.

Attempts to validate with a phone/laptop display at night did not decode a QR
code: the display image was too small, overexposed/blurred, and the go2rtc D235
stream was slow to start and unstable. The project owner decided that v0 will
use printed cards rather than displays, and directed that we assume QR reading
works for v0 instead of continuing optical testing now.

## Decision

For v0, proceed on the explicit assumption that QR recognition works optically
with printed cards on the D235 camera through go2rtc. Do not block the start of
v0 development on the optical validation task; record the task as unverified
and carry it into Phase 1 dry-run validation.

## Consequences

- Phase 0 discovery can be closed for v0 with the optical item marked waived
  rather than verified.
- The assumption may be wrong: QR version, module/card size, focus distance,
  lighting, glare and motion may require revised parameters or a different
  camera placement.
- Phase 1 must run a dry-run optical validation on the actual camera, starting
  with printed cards and then phone displays, in daylight and at night.
- Physical gate actuation must remain disabled until optical feasibility is
  actually demonstrated and explicitly approved; ROADMAP §12 completion still
  requires the validation.
- If optical testing fails later, this decision must be revisited (supersede
  this ADR with a new record) before relying on QR recognition for access
  control.
