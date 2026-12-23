# 3. Use the existing D235 SD stream for v0

Date: 2026-12-23

## Status

Accepted

## Context

The Tapo D235 is exposed through go2rtc as `tapo_d235_sd`
(`rtsp://10.1.2.96:8554/tapo_d235_sd`). Its on-demand startup is slow and the
stream dropped after short runs in Phase 0 testing, but it is the only D235
stream currently configured in go2rtc and the owner wants to proceed with it
for now.

## Decision

Use the existing go2rtc `tapo_d235_sd` stream for v0 development and dry-run
testing. Do not add an HD D235 alias or change go2rtc configuration without
approval.

## Consequences

- All video ingestion continues to go through go2rtc, never directly to the
  camera.
- Phase 1 must implement bounded reconnect handling and verify recovery within
  the 15-second target; the current observed startup/drop behaviour is a known
  risk.
- HD stream validation is deferred until a separate go2rtc SD/HD alias is
  approved or the existing stream capabilities are revisited.
