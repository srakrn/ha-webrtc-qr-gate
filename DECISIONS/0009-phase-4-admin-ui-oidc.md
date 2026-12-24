# 9. Phase 4 server-rendered admin UI and OIDC authentication

Date: 2026-12-23

## Status

Accepted

## Context

Phase 4 requires a responsive administration interface for dashboard,
credential management, visitor passes and audit logs, plus authentication
integrated with the existing mySchimudt identity provider. The roadmap asks for
a lightweight interface without frontend frameworks, LAN/VPN-only default
access, CSRF protection, no sensitive data in health endpoints, and visitor
passes that display an already-issued QR code without exposing the admin
interface or requiring internal network access. Phase 0 documented the IdP
(Authelia + OpenLDAP at `https://my.schimudt.com`, confidential clients using
Authorization Code + PKCE S256 and `client_secret_basic`, scopes `openid
profile email groups`, app admin group checks), but no SchimudtACCESS OIDC
client exists yet.

## Decision

- **Server-rendered UI.** FastAPI + Jinja2 templates with inline responsive CSS
  (no JavaScript framework, no external CDN assets). Pages:
  `/admin` dashboard (scanner/camera/HA/service status, counters, system
  resources, recent events, scanner enable/disable), `/admin/credentials`
  (list/filter, create/revoke), credential creation form with validity, usage
  limits and recurring-window parsing, one-time creation page with QR and
  visitor-pass downloads, `/admin/credentials/{id}` metadata and usage history,
  and `/admin/audit` filterable audit log. All rendered values are escaped.
- **One-time tokens and visitor passes.** Creation uses the Phase 2 engine;
  the raw token/payload is shown only in the creation response. QR PNGs are
  generated on demand with existing `zxing-cpp` plus a small standard-library
  PNG encoder. The visitor pass is a self-contained HTML document with inline
  CSS, branding, name, validity, instructions and an embedded QR data URI; it
  contains no admin navigation or external dependencies and can be downloaded
  and shared as a file without network access. Passes cannot be regenerated
  because raw tokens are not stored; administrators must save/share them at
  creation or revoke and reissue.
- **OIDC authentication.** `AuthService`/`OidcClient` implement confidential
  client Authorization Code + PKCE S256 using `httpx`: discovery, signed
  state/nonce/login-state cookie, token exchange with Basic client
  authentication, JWKS-fetched asymmetric JWT validation (issuer, audience,
  expiry, required claims, nonce), optional userinfo fetch with subject
  consistency check, and required membership in the configured
  `oidc_admin_group`. No OIDC endpoint, client ID/secret or group is invented;
  configuration holds placeholders until the real IdP client is created.
- **Sessions and CSRF.** Sessions are HMAC-SHA256-signed cookies containing
  subject/email/name/groups/CSRF token/expiry, `HttpOnly`, `SameSite=Lax`, and
  `Secure` by default (`SCHIMUDTACCESS_SESSION_COOKIE_SECURE`). The signing
  secret must be at least 32 characters. Every state-changing POST verifies a
  per-session CSRF token; login `next` paths are restricted to local relative
  paths. If OIDC/session values are incomplete, admin routes return 503 and
  the login page lists required configuration; `/healthz` stays minimal and
  public.
- **Dependencies.** Added `jinja2`, `pyjwt[crypto]`, `python-multipart` and
  moved `httpx` to runtime dependencies; templates are packaged in the wheel.

## Consequences

- A usable admin UI is available with OIDC configured; until then admin routes
  fail closed while the API/scanner diagnostics remain available.
- The real mySchimudt OIDC client, redirect URI and admin group must be created
  through the existing helper workflow with approval; tests use an in-process
  fake OIDC provider and signed test sessions.
- No raw token is stored or shown after creation, so QR/pass files are bearer
  credentials that must be treated like keys. Security review, rate limiting
  of repeated invalid scans, failure-injection/soak testing and deployment /
  backup runbooks remain Phase 5 work.
