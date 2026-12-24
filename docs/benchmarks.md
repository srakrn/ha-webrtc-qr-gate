# Performance benchmarks and Phase 1 validation

Measured on 2026-12-23. Values are reported as observed; targets are not
claimed unless a measurement supports them. No physical gate actuation or
Home Assistant interaction was performed.

## Summary

| Target | ROADMAP target | Phase 1 measured | Status |
|---|---|---|---|
| Scanner sampling rate | 3 FPS | 2.90 FPS over a 12 s synthetic stream (35 frames / 12.08 s) | Met in synthetic dry-run |
| Recognition latency | <1 s under good optical conditions | 1.23 ms/frame detector cost on synthetic QR; live optical test not possible | Not verified on camera |
| End-to-end gate command latency | <2 s | No gate command path exists in Phase 1 (dry-run only) | Not applicable |
| CPU utilisation | <25% of one logical core | 6.47% of one core (Python + FFmpeg child) on synthetic 1280x960 H.264 stream | Synthetic host only |
| Memory utilisation | <256 MB | Python max RSS 47.34 MiB; FFmpeg child max RSS 86.67 MiB | Synthetic host only |
| GPU requirement | None | Software decode used for all Phase 1 runs | Met |
| Continuous operation | 24/7 | Not tested | Deferred to Phase 5 soak |
| Stream recovery | Within 15 s after restoration | Reconnect loop verified in tests; live recovery not measurable (see blocker) | Unverified |
| Optical reliability | Printed cards and phone displays, daylight/night | Not tested with a physical subject in Phase 1 | **Blocker** |

## Phase 1 environment and method

### Portainer VM image smoke test (2026-12-24)

Built `schimudtaccess:7ed0e23` on `eich-portainer` (amd64, FFmpeg 5.1.9).
An isolated container verified `/healthz`, SQLite readiness, local sign-in
with TOTP, and access to the lens settings page. Packaged FFmpeg and ZXing
also decoded a synthetic QR on all three sampled frames with correction on.

The original `tapo_d235_sd` alias returned RTSP 404; the go2rtc stream list
showed `doorbell_sd` instead. A 35.06 s container dry-run on `doorbell_sd`,
using K1 = −0.25 and K2 = −0.10 at a 3 FPS sampling setting, scanned 102
frames (2.91 FPS including startup) with zero scan errors or reconnects.
CPU was 8.50% of one core, mean detection time was 0.97 ms/frame, and peak
RSS was 52.97 MiB (Python) and 90.50 MiB (FFmpeg), measured separately.
No physical QR target was presented.

### Live D235 lens correction smoke test (2026-12-24)

Two consecutive 25 s CLI dry-runs on the development Mac used the live
`tapo_d235_sd` go2rtc stream, sampled at 3 FPS and output at 640×480 without a
crop. The corrected run used `k1=-0.25`, `k2=-0.10`, and a centered optical
axis. These trial coefficients reduced visible curvature in a daylight frame;
they are uncalibrated.

| Correction | Frames scanned | Scan errors | Reconnects | CPU (% of one core) |
|---|---:|---:|---:|---:|
| Off | 51 | 0 | 0 | 3.56% |
| On | 39 | 0 | 1 | 7.61% |

The corrected run recovered after its first RTSP session returned 404. The
runs used different frames and had different startup times, so the table does
not isolate the filter's CPU cost. No QR test target was presented. Measuring
decode success and time to first decode still requires printed and phone QR
targets at the expected presentation positions in daylight and at night.

### Synthetic end-to-end dry-run

The target x86 scanner VM was not used for this run; measurements are on the
development host (`macOS-26.5.2-arm64`, Python 3.12.12, FFmpeg 8.1, NumPy
2.5.5, ZXing-C++ Python bindings). They validate the worker pipeline and give a
working baseline, but **must be re-measured on `eich-portainer`** and with the
real camera before claiming ROADMAP §10 targets.

Method:

1. Generate a 640x480 QR frame from a synthetic `schimudtaccess:v1:<token>`
   payload (correct envelope, QRCode only), upscale into a 1280x960 grayscale
   source image matching the D235 SD dimensions, and encode a 4 s H.264 MP4.
2. Run the real `python -m schimudtaccess.scanner --duration 12 --json`
   worker (`ScannerWorker`, `FFmpegStreamSession` code path, `QrDetector`,
   `DuplicateSuppressor`) against an FFmpeg wrapper that loops the local H.264
   file with `-re` (15 fps source), applies `fps=3`, aspect-preserving
   `scale`/`pad` to 640x480 and outputs raw gray frames. The wrapper substitutes
   only the input URL because the live go2rtc stream was unavailable (below);
   it uses the same FFmpeg filter/output options as production.
3. Record `WorkerStats` and `getrusage` self/child CPU and max RSS over the run.

Observed JSON summary:

```json
{
  "resources": {
    "child_max_rss_mib": 86.67,
    "cpu_percent_one_core": 6.47,
    "cpu_seconds": 0.782,
    "python_max_rss_mib": 47.34,
    "wall_seconds": 12.079
  },
  "stats": {
    "average_detection_ms": 1.226,
    "average_fps": 2.898,
    "candidates_emitted": 1,
    "duplicates_suppressed": 34,
    "frames_dropped_buffered": 0,
    "frames_dropped_stale": 0,
    "frames_received": 35,
    "frames_scanned": 35,
    "handler_errors": 0,
    "reconnects": 0,
    "scan_errors": 0,
    "stream_sessions": 1,
    "unrelated_qr_ignored": 0
  }
}
```

Interpretation:

- The worker detected the QR code on every frame and emitted exactly one
  candidate; the remaining 34 visible frames were suppressed as duplicates.
- Detector cost averaged 1.23 ms per 640x480 frame (42.9 ms total over 35
  frames), far below the frame interval at 3 FPS.
- Sampling was 35 frames in 12.08 s including session startup/shutdown, i.e.
  2.90 FPS against a 3 FPS target; steady-state frame timestamps covered
  ~11.95 s. Python used 47.34 MiB max RSS and the FFmpeg child 86.67 MiB max
  RSS. Both are below the 256 MB target individually; aggregate RSS was not
  measured.
- CPU was 6.47% of one logical core (0.782 s CPU / 12.079 s wall), including
  H.264 decode, scaling and QR detection. On the development host this is well
  below 25%, but it is not a substitute for the x86 VM benchmark.

Phase 0 x86 decode-only baseline (from
[`docs/discovery/camera-feasibility.md`](discovery/camera-feasibility.md))
remains the only x86 measurement: 3.0-3.2% of one core and 66-69 MiB max RSS
for `tapo_d235_sd` scaled to 640 width (decode only, no QR recognition).

### Live go2rtc stream dry-run attempt

Using the configured `tapo_d235_sd` go2rtc RTSP URL from the local `.env`
(never printed or logged), the CLI dry-run was attempted twice:

- 30 s run: one stream session, 0 frames received/scanned, 0 reconnects.
- 75 s run: session started 22:42:37 and was ended by the 45 s startup timeout
  with 0 frames; FFmpeg reported `exit_code=183` and
  `Error opening input files: Invalid data found when processing input`. The
  worker reconnected once (second session started 22:43:23); 0 frames total;
  Python max RSS 45.34 MiB, child max RSS 12.44 MiB, CPU 0.21% of one core over
  75 s.
- Two manual sanitized `ffmpeg` probes (TCP and UDP RTSP transport, 35 s
  timeout each) also produced no frames/output before timeout.

This differs from the Phase 0 observation of slow (8.8-24.4 s) but eventually
successful startup. No go2rtc, camera, Home Assistant or network configuration
was changed. The live stream did not yield frames for the scanner during this
Phase 1 run, so recovery within 15 s after restoration and any live-stream
resource figures remain unverified. This is an infrastructure blocker to
re-check (camera availability / go2rtc on-demand stream state), not evidence
that the target is met.

### Live go2rtc stream retry (2026-12-23, after Phase 4 work)

A later 30 s dry-run CLI benchmark (`python -m schimudtaccess.scanner
--duration 30 --json`) against the configured `tapo_d235_sd` go2rtc RTSP URL
successfully received and scanned frames:

```json
{
  "resources": {
    "child_max_rss_mib": 80.8,
    "cpu_percent_one_core": 6.79,
    "cpu_seconds": 2.041,
    "python_max_rss_mib": 48.94,
    "wall_seconds": 30.071
  },
  "stats": {
    "average_detection_ms": 1.088,
    "average_fps": 2.627,
    "frames_dropped_buffered": 1,
    "frames_dropped_stale": 0,
    "frames_received": 80,
    "frames_scanned": 79,
    "handler_errors": 0,
    "reconnects": 0,
    "scan_errors": 0,
    "stream_sessions": 1
  }
}
```

- The stream stayed connected for the whole run with one session and zero
  reconnects/scan errors, averaging 2.63 FPS (target 3 FPS).
- CPU was 6.79% of one logical core; Python max RSS 48.94 MiB and FFmpeg child
  max RSS 80.8 MiB on the development host.
- No QR code was presented, so candidates/denials are zero; this confirms live
  frame ingestion only, not optical recognition feasibility. Optical validation
  in daylight/night with printed cards and phone displays remains open, and
  no physical gate actuation was attempted.
- The earlier no-frame Phase 1 blockage appears intermittent (or tied to
  on-demand stream state); stream recovery within 15 s after interruption was
  not exercised by this run and remains unverified.

## Optical validation status

**Not completed.** No physical card or phone display was presented to the D235
camera during Phase 1. The required dry-run matrix from
[`docs/discovery/camera-feasibility.md`](discovery/camera-feasibility.md) is
still open:

1. Printed cards first (the intended v0 medium), in daylight and at night.
2. Phone/laptop displays, in daylight and at night.
3. Record pass/fail versus card/display size, distance, angle, lighting, glare
   and motion; record recognition latency.
4. Re-run this benchmark, including CPU/memory, against the live stream on
   `eich-portainer`.

Until those tests pass and physical actuation is explicitly approved, the
scanner stays in dry-run mode and the gate must not be actuated.

## Automated test coverage

`make check` passes on 2026-12-23: Ruff lint/format, strict mypy on `src/` and
231 pytest tests covering the scanner, credential engine/migrations, atomic
redemption concurrency, gate adapters, access flow/gate safety, MQTT discovery
and events, OIDC/session/CSRF authentication, admin UI/QR/SVG/visitor passes
and audit logging:

- credential payload parsing, unrelated QR rejection, SHA-256 hash-only
  candidate/fingerprint and no raw token in logs/CLI output;
- duplicate suppression while visible, brief miss tolerance and re-arm after
  absence;
- bounded frame buffer overflow, stale-frame dropping and blocking receive;
- FFmpeg command construction (go2rtc RTSP, TCP transport, FPS, crop,
  scale/pad, raw gray, optional hwaccel), subprocess frame reading, URL
  redaction in stderr, prompt close/reap and refusal to start twice;
- worker reconnect without overlapping sessions, stale frames, handler/detector
  errors, duration stop, start failures, dry-run enforcement and lock conflict;
- FastAPI `/healthz` liveness with scanner disabled/misconfigured/non-dry-run.

## How to reproduce

```sh
make check                       # lint + strict mypy + 84 tests
make benchmark                   # 60 s dry-run on configured go2rtc stream (JSON)
make scan                        # interactive dry-run scanner worker
```

For the synthetic benchmark, run the same CLI with `SCHIMUDTACCESS_RTSP_URL`
pointing at a local FFmpeg wrapper as described above; all temporary files were
kept outside the repository and deleted after measurement.
