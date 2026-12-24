# 0019. Optional expiry for all credential types

Date: 2026-12-24

## Status

Accepted

## Context

Administrators need to set an expiry date and time on a QR code both while
creating it and while updating it later. Previously the creation form only
exposed `valid_until` for temporary credentials, permanent credentials
rejected any expiry, and the post-creation expiry editor was hidden for
permanent credentials even though the engine already accepted optional expiry
for single-use, limited-use and recurring credentials.

## Decision

- Allow `valid_until` as an optional field on `permanent` credentials as well
  as on `single_use`, `limited_use` and `recurring`; keep it required for
  `temporary`. Permanent credentials still cannot have `max_uses`; omitting
  `valid_until` keeps the previous "valid until revoked" behaviour.
- Expose the **Valid until** field in the credential creation form for every
  credential type (required only for temporary), and allow setting, changing
  or clearing it from the credential detail page for every non-revoked
  credential.
- Keep the existing shared validation rules: a non-null expiry must be after
  `valid_from`, after the current time, and is exclusive at redemption.
- Update the descriptive copy and docs so `permanent` means no usage limit
  with an optional expiry rather than an implicit prohibition on expiry.

## Consequences

- One consistent expiry workflow covers creation and later updates for all
  credential types. Existing permanent credentials without `valid_until`
  behave exactly as before.
- A permanent credential with an expiry now returns `expired` after that
  timestamp; administrators can clear or extend the expiry later.
- This supersedes part of ADR 0007's "permanent has no expiry" policy.
