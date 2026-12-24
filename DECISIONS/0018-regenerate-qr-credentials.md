# 0018. Regenerate QR credentials by rotating token hashes

Date: 2026-12-24

## Status

Accepted

## Context

Once issued, a credential's QR code or downloaded visitor pass could only be
invalidated by revoking the whole credential. Administrators need a way to
replace a lost, shared or exposed QR code while keeping the credential's
metadata, validity, action set, usage history and limits.

## Decision

- Add an atomic `CredentialEngine.regenerate_credential()` operation that
  generates a new token, replaces only the stored `token_hash` in one
  `BEGIN IMMEDIATE` transaction and returns a one-time `IssuedCredential`.
- The previous token hash is overwritten, so the old QR code and any previously
  downloaded passes immediately evaluate as `unknown_credential`.
- Preserve the credential ID, name, type, `valid_from`, `valid_until`,
  `max_uses`, `use_count`, action set, recurring windows, notes, creation time
  and audit history. Revoked credentials cannot be regenerated.
- Expose a confirmed CSRF-protected action on the credential detail page.
  The POST response is a one-time issued page showing the new QR and pass
  downloads; the raw token is never stored, logged, placed in a redirect URL
  or shown on later detail/list pages.

## Consequences

- Old QR codes and passes stop working immediately without deleting the
  credential or its audit history.
- Remaining uses and expiry are unchanged, so regeneration cannot bypass
  usage limits or revive a revoked credential.
- Anyone holding the old QR learns only that it is unknown; no new secret is
  disclosed. The new raw code is displayed exactly once, like initial creation.
