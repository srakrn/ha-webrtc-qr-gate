# 5. Phase 1 scanner uses FFmpeg raw frames, ZXing-C++ and dry-run only

Date: 2026-12-23

## Status

Accepted

## Context

The scanner worker must consume the existing go2rtc RTSP stream only, sample at
3 FPS by default, support configurable resolution/ROI and optional hardware
decoding, reconnect after stream interruptions, use bounded frame buffering,
prevent duplicate FFmpeg processes, suppress repeated scans while a code
remains visible, and never persist frames or log raw credential tokens. The
project is still pre-optical-validation and no gate actuation is approved.

## Decision

Implement the Phase 1 scanner as a thread-safe synchronous worker
(`schimudtaccess.scanner`) with these boundaries:

- One FFmpeg subprocess per RTSP session. It reads only the configured
  `rtsp://`/`rtsps://` go2rtc URL, applies `fps`, optional `crop`, aspect-
  preserving `scale`/`pad` to configured dimensions (default 640x480), and
  writes grayscale `rawvideo` to stdout. Optional `-hwaccel` is configurable
  but unverified on the scanner host.
- A bounded `FrameBuffer` (default capacity 1) holds only the newest frame(s);
  overflow and frames older than `stale_frame_seconds` at scan time are
  discarded and counted.
- QR recognition uses ZXing-C++ in QR-only mode on the grayscale frame. The
  scanner accepts only `schimudtaccess:v1:<32-128 token chars>` payloads (see
  ADR 0006), ignores all other QR content, and never navigates to or executes
  decoded text.
- Each RTSP session closes and reaps its FFmpeg process before the next session
  starts. Reconnect uses bounded exponential backoff (default 1-5 s), a startup
  timeout that tolerates go2rtc on-demand startup (default 45 s), a stalled-
  stream timeout (default 10 s), and an advisory lock file to prevent two
  worker processes. No frames/commands are queued across outages.
- Duplicate suppression is per credential token hash: emit on first detection,
  suppress while present (tolerating missed frames), and re-arm only after the
  code has been absent for `duplicate_suppression_seconds` (default 5 s).
- Phase 1 **fails closed on actuation**: workers require `dry_run=true`; the
  default handler only logs a short token hash fingerprint. No Home Assistant
  client exists yet. The admin FastAPI service can optionally run the worker
  in an isolated background thread when `scanner_enabled=true` (default off),
  leaving `/healthz` independent; the CLI `python -m schimudtaccess.scanner`
  is the primary dry-run and benchmark entry point.

## Consequences

- FFmpeg is an external runtime dependency (already installed in the Docker
  image); no additional Python dependencies were introduced.
- Raw tokens exist only transiently inside the detector; hashes and short
  fingerprints are reused by the Phase 2 credential engine and audit log.
- Optical feasibility, the unstable go2rtc D235 stream and the 15 s recovery
  target remain unverified/observed risks; dry-run measurements are recorded
  in `docs/benchmarks.md`. Physical gate actuation remains disabled and
  unapproved.
