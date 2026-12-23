# Camera feasibility and baseline measurements

Verified 2026-12-23 on `eich-portainer` (VM 100) and the Proxmox host.

## Hardware decoding capabilities

- **Scanner VM (`eich-portainer`):** no `/dev/dri`; no GPU/VAAPI device
  available. Kernel 6.1.0-52-amd64, 4 vCPU, 8 GiB RAM, Intel virtualised CPU
  flags. Hardware decoding is therefore unavailable on the scanner host.
- **Proxmox host (`eich`):** i5-9500T with Intel UHD Graphics 630; host has
  `/dev/dri/card1` and `/dev/dri/renderD128`, but `qm config 100` shows no
  `hostpci` passthrough and `vga: serial0`. The host iGPU is not exposed to the
  Portainer VM.
- **go2rtc container:** image includes FFmpeg reporting `vdpau vaapi qsv drm
  vulkan` accel methods, and VAAPI/QSV driver packages are installed in the
  custom image, but without `/dev/dri` no hardware device can be used.
- **Conclusion:** Phase 1 runs software decoding only. Hardware decode would
  require a deliberate VM/container PCI passthrough change and approval, and is
  optional per the roadmap.

## Baseline CPU and memory

Method: FFmpeg 9.1 inside the go2rtc container (`hassstack-go2rtc-1`), decoding
the live H.264 stream from go2rtc RTSP with `-an`, `fps=3` filter, 30 output
frames per test, `-f null -`. CPU = user+sys / wall, expressed as % of one
logical core; max RSS via POSIX `wait4` for the FFmpeg child. Host load was low
(4 vCPU). Results:

| Stream / filter | Input format | Wall | CPU (user+sys) | % of one core | Max RSS |
|---|---|---|---|---|---|
| `tapo_d235_sd`, `fps=3` | 1280×960, 15 fps | 11.26 s | 0.36 s | 3.2% | 65.9 MiB |
| `tapo_d235_sd`, `fps=3,scale=640:-1` | 1280×960, 15 fps | 13.75 s | 0.41 s | 3.0% | 69.1 MiB |
| `carport`, `fps=3` | 2560×1440, 15 fps | 10.99 s | 0.85 s | 7.8% | 109.7 MiB |
| `carport`, `fps=3,scale=1280:-1` | 2560×1440, 15 fps | 11.10 s | 0.98 s | 8.8% | 120.4 MiB |

Additional observations:

- `docker stats --no-stream` sample: `hassstack-go2rtc-1` CPU 5.02%, memory
  33.23 MiB, 12 PIDs; `hassstack-hass-1` CPU 1.52%, memory 1.102 GiB.
- These figures cover **video decode/sampling only**; QR recognition cost is not
  yet benchmarked on the x86 host. A preliminary local ZXing-C++ run decoded
  1280×960 gray frames in roughly 14–29 ms/frame, which is not an x86
  benchmark and must be re-measured in Phase 1.
- Decoder-only usage is well below the roadmap targets (<25% of one logical
  core, <256 MB), leaving headroom for QR decoding. End-to-end scanner resource
  usage still needs measurement in Phase 1.

## Optical validation status

**Not completed — waived for v0 by the project owner** (see
[ADR 0002](../../DECISIONS/0002-defer-optical-validation-for-v0.md)). The
v0 work explicitly assumes QR recognition works optically; this is unverified.

What was attempted on 2026-12-23 at night (Bangkok time, ~22:17–22:20):

- Captured the D235 stream at ~3 FPS through FFmpeg + go2rtc and decoded with
  ZXing-C++ 3.2.2 (Python bindings) after pulling ABI3 wheel to a temporary
  environment.
- Test QR payload: `schimudtaccess:v1:` + 32 random alphanumeric characters,
  QR version 4 (33×33 modules), generated with OpenCV QRCodeEncoder and verified
  decodable locally by ZXing-C++.
- Display tests on a phone/laptop screen produced **0 detections**:
  - First attempt (22:17:11–15): 13 frames over 4.3 s while the subject/phone was
    small in the frame (~20 px phone width at 1280×960); no detection.
  - Second attempt (22:19:44–46): 6 frames of a laptop screen close to the
    camera; QR occupied ~180×160 px but was overexposed/washed out and blurred
    and was not recovered even after crop/upscale/adaptive thresholding with
    ZXing or OpenCV.
- The stream also stalled/dropped during these attempts (see
  [go2rtc.md](go2rtc.md#observed-stream-behaviour)), so the 60 s polling window
  was incomplete.
- No daylight test or printed-card test has been done yet.

Follow-up required in Phase 1 (dry run): test printed cards first (as intended
by the owner), then phone displays, in both daylight and night conditions;
record pass/fail vs size, distance, orientation, lighting and motion; benchmark
recognition latency and CPU/memory. Do not enable physical gate actuation until
optical feasibility is actually demonstrated and approved.
