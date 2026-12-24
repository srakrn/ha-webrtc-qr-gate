# 0021. Serve issued QR/pass downloads as HTTP attachment responses

Date: 2026-12-24

## Context

The one-time credential page previously embedded QR PNG/SVG, visitor pass PNG
and pass HTML as `data:` URIs behind `<a download="...">` links. Mobile
browsers — especially iOS Safari and in-app browsers — often ignore the
`download` attribute for `data:` URLs, block top-level `data:` navigation, or
open the data URI in the current tab. The pass PNG data URI is also ~120 KB of
base64 in the page, and a failed navigation on a one-time page can lose access
to the raw code.

## Decision

- Replace the client-side `data:` links on the one-time issued page with
  CSRF-protected POST forms to
  `POST /admin/credentials/{credential_id}/download`.
- The form submits the one-time `payload` and an `asset` key (`qr-png`,
  `qr-svg`, `pass-png`, `pass-html`). The server verifies the payload parses and
  its token hash still matches the credential before generating the requested
  bytes.
- Return normal HTTP responses with the correct media type and
  `Content-Disposition: attachment; filename="..."`, plus `Cache-Control:
  no-store` and `X-Content-Type-Options: nosniff`. This uses the browser's
  native download handling and works on mobile without any JavaScript.
- Keep only the QR preview as a small inline `data:` image; the issued page no
  longer embeds the visitor pass PNG/HTML data URIs. Stale pages whose payload
  was rotated fail closed with HTTP 400.

## Consequences

- Phone downloads work as regular same-origin HTTP attachments instead of
  relying on `data:` URI download support.
- Issued pages are much smaller and faster to render, and raw payloads are
  never persisted or logged; they are only echoed back in the POST body to
  render the requested attachment.
- Download links must be submitted as forms rather than right-click/copy URL;
  the one-time page is already admin-only and CSRF-protected.
