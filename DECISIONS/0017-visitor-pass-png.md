# 0017. Phone-sized visitor passes with PNG download

Date: 2026-12-24

## Status

Accepted

## Context

Visitor passes were downloadable only as a standalone HTML document with a
fixed 184 px QR code and a vertically long layout. The request is to offer a
PNG download too, and to make the QR code as large as possible in both formats
while the whole pass still fits a phone screen.

The administration service has no browser or SVG renderer available at
runtime. Existing QR PNGs use `zxing-cpp` plus a small standard-library PNG
encoder, but a full pass needs typography and the supplied brand mark.

## Decision

- Add `pillow` as a runtime dependency for server-side visitor pass PNG
  composition. The Docker runtime installs `fonts-dejavu-core`; the renderer
  also falls back to common system fonts and finally Pillow's bundled default
  font.
- Ship a transparent PNG rendering of the supplied compact SchimudtACCESS logo
  with the static assets so the PNG pass uses the real brand lockup.
- Render the QR matrix from `zxing-cpp` directly into the PNG at an integer
  module scale (crisp edges). The pass PNG canvas is 1080×1920 (portrait phone
  screen). The layout measures all text first and gives the QR the largest
  integer-scaled square that fits both the width and remaining height. With a
  compact v2 payload this yields a 32 px module QR (1056 px including quiet
  zone) at the maximum.
- Redesign the standalone HTML pass to a compact phone-first layout: inline
  compact logo, smaller typography, and a height-aware QR size
  (`clamp(160px, calc(100dvh - 380px), 100%)`) so the card fits modern phone
  viewports (390×844 and shorter) without scrolling while using the full card
  width for the QR.
- Creation page offers both “Download pass PNG” and “Download pass HTML”.
  Passes remain one-time, self-contained downloads and are not persisted.

## Consequences

- The service gains a Pillow runtime dependency and one small PNG logo asset;
  container size increases slightly with the font package.
- Both pass formats use the same content/layout order and brand colours; the
  PNG is a fixed phone-screen image while the HTML stays responsive and
  printable.
- Text in the PNG is rasterised with the available DejaVu/system font rather
  than the browser's live font stack.
- QR codes remain large, crisp and decodable from the full pass PNG; no new
  secrets or server-side persistence are introduced.
