# 10. Compact v2 QR payload and lower-density QR rendering

Date: 2026-12-23

## Status

Accepted

## Context

The original v1 payload `schimudtaccess:v1:<43-char token>` produced a dense
QR code (33 data modules plus quiet zone, rendered at 41 modules before the
earlier border cleanup) that was harder to read at the small displayed sizes
used by the admin page and visitor passes. The request was to make the QR
itself less dense for better readability, not merely scale the image down.
Roadmap requirements still demand opaque random tokens with at least 128 bits
of entropy and no secrets/URLs/commands in QR payloads.

## Decision

- Introduce a compact v2 envelope `sa:v2:<token>` for newly issued credentials.
  New tokens are 18 random bytes via `secrets.token_urlsafe(18)` = 24
  URL-safe characters (144 bits of entropy), within the existing 128-bit
  requirement. The scanner accepts both legacy `schimudtaccess:v1:<32-128
  token chars>` and compact `sa:v2:<22-128 token chars>` payloads; both yield
  only the SHA-256 token hash. Existing v1 credentials remain valid; new
  credentials use v2. Storage schema and hashing do not change.
- Generate QR codes with explicit error-correction level `L` (`zxing-cpp`) so
  the compact payload fits QR version 2: 25 data modules plus the 4-module
  quiet zone = 33x33 modules, versus 33 data modules (41x41 with quiet zone)
  before. QR images use the quiet zone already supplied by ZXing (no extra
  padding), scale 4 PNG output (~132 px), compact 148 px display styling, and
  crisp SVG output. SVG export is available from the one-time creation page;
  visitor passes embed the inline SVG QR.

## Consequences

- New QR codes have substantially larger modules at the same display size and
  are easier to present/scan; SVG remains infinitely scalable for print.
- Legacy v1 QR codes stay scannable; they cannot be converted to compact v2
  without reissuing the credential because raw tokens are not stored.
- v1-only scanner builds would ignore v2 payloads; the scanner and credential
  engine ship together in the monolith and both are updated here.
- Static QR codes remain bearer credentials; compact size does not change the
  requirement to treat printed/shared passes like keys.
