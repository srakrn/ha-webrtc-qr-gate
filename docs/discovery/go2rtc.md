# go2rtc discovery

Verified 2026-12-23. Credentials are intentionally omitted from this document.

**2026-12-24 update:** The running go2rtc instance now registers `doorbell_sd`
instead of `tapo_d235_sd`. The old RTSP path returned 404. The scanner on
`eich-portainer` received video from `rtsp://10.1.2.96:8554/doorbell_sd`.
Stream names and configuration described below reflect the original discovery.

## Running instance

- Container: `hassstack-go2rtc-1` on `eich-portainer` (10.1.2.96).
- Image: `go2rtc-d235:1.11.0` — a local custom build of go2rtc 1.11.0
  (`085d6ab.dirty`). The image history shows a locally built `go2rtc` binary
  copied over the upstream image with Intel VAAPI/QSV drivers installed in the
  image. Matching local source tree with uncommitted modifications was found at
  `/private/tmp/codex-d235-go2rtc-src` on the Mac (Tapo source alias support and
  raw Opus PES handling); it is not tracked in this repository.
- `network_mode: host`, privileged, config volume `hassstack_go2rtc` mounted at
  `/config`.
- Config file `/config/go2rtc.yaml` (mode 0600) is inside the volume at
  `/var/lib/docker/volumes/hassstack_go2rtc/_data/go2rtc.yaml`.
- The D235 source URL is kept out of `go2rtc.yaml` in
  `/config/.tapo-d235.source` (mode 0600) and referenced through a
  `tapo.source_files` alias; the custom patch ensures
  `/api/streams` shows `tapo:doorbell_sd` instead of the credential-bearing
  URL.
- API: `http://10.1.2.96:1984`; RTSP: `rtsp://10.1.2.96:8554/<stream>`;
  WebRTC: port 8555.
- Timezone in container: `Asia/Bangkok`.

## Streams and candidate camera

Configured streams include `carport`, `hughugf1`, `hughugf2`, `lr`, `outw`,
`outz`, `wz`, and `tapo_d235_sd`. The ones relevant to this project:

| Stream | Camera | Source through go2rtc | Format |
|---|---|---|---|
| `tapo_d235_sd` | Tapo D235 doorbell, 10.1.2.28 (HA `tapo_control` entry title `10.1.1.135`, `ip_address=10.1.2.28`) | `tapo:doorbell_sd` alias to `.tapo-d235.source` (`tapo://…@10.1.2.28?subtype=1&audio=opus`) | H.264 Main, 1280×960, 15 fps + Opus 48 kHz stereo |
| `carport` | Tapo C520WS, 10.1.2.21 | RTSP `stream1` + `tapo://…@10.1.2.21` | H.264, 2560×1440, 15 fps (plus audio) |
| `tapo_d235_sd` HD candidate | Tapo D235 | Not configured in go2rtc; SD only | Unverified; would need a new go2rtc alias (subtype 0) and approval to change config |

The project must consume **only** go2rtc RTSP streams, never the camera
directly. Stream selected for v0 per
[ADR 0003](../../DECISIONS/0003-use-d235-sd-stream-for-v0.md), and configured
in the local `.env`:

```text
rtsp://10.1.2.96:8554/tapo_d235_sd
```

The `carport` stream is a secondary high-resolution camera but is not the
specified Tapo D235; it can be used later for comparative HD/SD testing.

## Observed stream behaviour

- On-demand startup is slow and variable: a single `/api/frame.jpeg` request
  took **17.2 s**; FFmpeg first-frame latency was **8.8 s** in one run and
  **24.4 s** in another while the stream was idle.
- Streams are unstable after connecting:
  - One 15 s FFmpeg run yielded 42 frames (~3 FPS after startup).
  - A 60 s attempt produced 13 frames over 4.3 s (camera timestamps
    22:17:11–22:17:15) then dropped.
  - Another attempt produced 6 frames over ~2 s (timestamps 22:19:44–46) then
    dropped, and rapid reconnects did not recover frames for the rest of the
    minute.
- One go2rtc log line: `internal/rtsp/rtsp.go:286 > error="unsupported method: GET"`.
- This does not yet demonstrate the ROADMAP §10 requirement of stream recovery
  within 15 s; investigate the custom Tapo producer / reconnect path in Phase 1.

## Security finding

`GET http://10.1.2.96:1984/api/config` was reachable unauthenticated on the LAN
and returned the upstream stream URLs **including camera credentials** (the
custom alias hides only the D235 secret source; other streams were exposed).
Do not record or copy that output. This existing exposure needs owner approval
to restrict (firewall/port binding/API auth) and to rotate credentials.
