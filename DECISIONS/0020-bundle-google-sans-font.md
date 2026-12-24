# 0020. Bundle Google Sans for visitor pass PNG rendering

Date: 2026-12-24

## Context

The 1080×1920 visitor pass PNG was rendered with DejaVu/system fallback fonts
(ADR 0017), while the Schimudt brand palette specifies Google Sans. The
container runtime does not provide Google Sans, so server-rendered PNG passes
did not match the brand typography.

## Decision

- Bundle the Google Sans variable font at
  `src/schimudtaccess/web/static/fonts/GoogleSans-Variable.ttf` so it is
  packaged in the wheel and available in the runtime container without
  external network or system font dependencies.
- Load Google Sans first in the Pillow pass renderer and select its `Regular`
  or `Bold` variation; keep the existing DejaVu/system font search as a
  fallback if the bundled file is unavailable.
- Leave the HTML pass using its browser font stack with `"Google Sans"` first,
  which now matches the PNG when Google Sans is available to the browser.

## Consequences

- Generated visitor pass PNGs use the brand typeface consistently in local
  development and Docker deployments.
- The package/wheel grows by about 4.8 MB for the full variable font; no
  runtime font packages or network fetches are required for the PNG path.
- This supersedes the font-choice portion of ADR 0017.
