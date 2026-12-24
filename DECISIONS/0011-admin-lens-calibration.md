# 11. Admin lens calibration and local still preview

Date: 2026-12-24

## Status

Accepted

## Context

FFmpeg lens correction is optional and tunable via environment variables.
Finding suitable coefficients is easier when administrators can compare the
same full camera frame before and after correction.

## Decision

- Keep environment configuration as the baseline. The authenticated admin UI
  can save or remove one complete lens correction override in SQLite. Both
  scanner entry points load it on start, without changing other settings.
- Use a browser-local still image for an approximate preview of the radial
  transformation. Use FFmpeg for actual scanner frames. No preview image is
  sent to the server or presented to the credential scanner.

## Consequences

Saving or resetting does not restart a running scanner. An administrator
chooses when to stop and start it. Previewing needs an uncropped still and
does not validate recognition, runtime performance, or scan crop coverage.
