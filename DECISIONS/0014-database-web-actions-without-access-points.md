# 0014 — Web-managed action sets without access points

Date: 2026-12-24
Status: Accepted
Supersedes: 0013 where it requires TOML action configuration and access points

## Context

Configurable scan actions replaced direct gate control (ADR 0013), but kept a
deployment-time TOML file and credential-level access-point permissions. Those
layers add no value for the single-scanner deployment and prevent routine
configuration through the admin interface.

## Decision

- Action definitions move from TOML into SQLite and are managed under
  **Actions** in the authenticated admin UI. An action set owns a name,
  cooldown, enabled flag and ordered Home Assistant automation IDs. Failure
  denial reasons map directly to an action set.
- Credentials reference an action set identifier with a foreign key instead of
  an access-point permission list. The set can be changed without reissuing the
  QR token.
- Access points are removed from settings, credentials, evaluation, audit
  records, events, MQTT payloads and the UI. Historical audit rows whose denial
  depended only on access-point or gate policy are retained as `legacy_policy`.
- CRUD operations run in SQLite transactions with validation, CSRF protection
  and admin authentication. Referenced sets cannot be deleted and can be
  disabled instead. A scan pins an immutable plan before dispatch, and active
  cooldowns remain keyed by credential fingerprint across edits.
- At-most-once dispatch, persistent cooldown claims, audit attempts, failure
  mapping restrictions and dry-run behaviour from ADR 0013 remain unchanged.

## Consequences

No restart or configuration file edit is needed to configure actions. Every
admin can now configure arbitrary Home Assistant automations; the admin role is
already trusted to issue credentials and therefore to grant access. The
interface warns that failure automations can be triggered by anyone presenting
a valid-looking credential and must not operate physical access.
