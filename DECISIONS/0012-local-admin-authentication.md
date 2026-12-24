# 12. Local admin authentication and optional TOTP

Date: 2026-12-24

## Status

Accepted

## Context

A test deployment should be able to use the admin UI before a mySchimudt
client has been provisioned.

## Decision

- Keep OIDC as the default; choose local mode explicitly. Authenticate one
  environment-configured administrator with a salted scrypt password hash.
  No plaintext password is stored. An optional Base32 key enables six-digit
  TOTP (via PyOTP), compatible with Google Authenticator.
- Reuse signed sessions and CSRF checks, with a separate signing key derived
  for local credentials. Changing those credentials invalidates local
  sessions. Protect the sign-in form itself with a signed, expiring state
  cookie and a matching form token.
- Store a single local attempt budget in SQLite (five attempts per minute)
  and consume accepted TOTP time steps atomically to prevent code replay.
  Local login is unavailable if its configuration or storage is unavailable.

## Consequences

Local mode has no account-management or recovery UI. Reset passwords or
replace authenticator keys through deployment configuration. Keep the
administration interface LAN/VPN-only and use HTTPS.
