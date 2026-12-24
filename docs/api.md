# Administration routes and authentication

Status: Phase 4 implemented. The interface is server-rendered and intended for
LAN/VPN-only deployment; no JSON admin API exists yet. Phase 5 may add formal
API documentation if a separate API is introduced.

## Authentication

OIDC configuration (all required before admin routes are enabled):

- `SCHIMUDTACCESS_OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`
- `SCHIMUDTACCESS_OIDC_REDIRECT_URI` (must match the registered client)
- `SCHIMUDTACCESS_OIDC_ADMIN_GROUP` (LDAP/POSIX group allowed to administer)
- `SCHIMUDTACCESS_SESSION_SECRET` (>=32 chars), cookie name/secure/max-age settings

Flow: `/auth/login` redirects to the configured IdP authorization endpoint with
Authorization Code + PKCE S256, state and nonce. `/auth/callback` exchanges the
code with `client_secret_basic`, validates the ID token via JWKS (issuer,
audience, expiry, nonce, required claims), optionally fetches userinfo, requires
the configured admin group, and sets an HMAC-signed `HttpOnly` `SameSite=Lax`
session cookie (Secure by default). `/auth/logout` clears the local session.

If OIDC/session configuration is incomplete, `/auth/login` explains the
missing configuration (503) and all `/admin*` routes return 503; no admin data
is served. Unauthenticated GETs redirect to login; unauthenticated POSTs return
401. All state-changing POSTs require the session CSRF token (403 on failure).
`next` paths are restricted to local relative paths.

## Pages

| Method | Path | Purpose |
|---|---|---|
| GET | `/healthz` | Liveness only: `{"status":"ok"}` |
| GET | `/readyz` | Credential storage readiness: `{"status":"ready"}` or HTTP 503 |
| GET | `/auth/login` | Start OIDC login / show configuration help |
| GET | `/auth/callback` | OIDC authorization-code callback |
| POST | `/auth/logout` | Clear local session (CSRF) |
| GET | `/admin` | Dashboard and scanner enable/disable |
| POST | `/admin/scanner` | Toggle scanner supervisor (CSRF) |
| GET | `/admin/credentials` | List active or all credentials |
| GET/POST | `/admin/credentials/new` | Create credential; returns one-time QR/pass page (HTML and PNG visitor pass downloads) |
| GET | `/admin/credentials/{id}` | Credential details and usage history; edit expiry or regenerate QR after creation |
| POST | `/admin/credentials/{id}/revoke` | Revoke credential (CSRF) |
| POST | `/admin/credentials/{id}/regenerate` | Rotate token and show a new one-time QR/pass (CSRF) |
| POST | `/admin/credentials/{id}/download` | Download QR PNG/SVG or visitor pass PNG/HTML as an attachment (CSRF) |
| POST | `/admin/credentials/{id}/expiry` | Update credential expiry (CSRF) |
| POST | `/admin/credentials/{id}/action-set` | Assign action set (CSRF) |
| GET | `/admin/actions` | Manage action sets, generic QR notification, failure actions, failure-action budget and Home Assistant connection tests |
| GET/POST | `/admin/actions/new` | Create action set (CSRF) |
| GET/POST | `/admin/actions/{id}` | View/edit/delete action set (CSRF for mutations) |
| POST | `/admin/actions/test-connection` | Read-only Home Assistant connection test (CSRF) |
| POST | `/admin/actions/{id}/test` | Trigger the saved action set once as an explicit admin test (CSRF) |
| POST | `/admin/actions/failures/{reason}` | Bind/clear a failure-action set (CSRF) |
| POST | `/admin/actions/dispatch-policy` | Update the failure-action budget (CSRF) |
| GET | `/admin/audit` | Filterable audit log (`credential_id`, `limit`) |

Credential creation shows the raw payload/QR/visitor pass only once; later
pages show only metadata, fingerprint and audit history. Security details and
known Phase 5 gaps (rate limiting, security review, backup runbook) are tracked
in `docs/architecture.md` and the ADRs.
