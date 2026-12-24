# 7. Phase 2 credential engine: SQLite, atomic redemption and audit log

Date: 2026-12-23

## Status

Accepted

## Context

Phase 2 requires a credential engine with database schema and migrations,
credential creation and validation, expiry/revocation/usage limits, atomic
redemption and audit logging. Credentials must never store or log raw bearer
tokens, concurrent redemptions must not double-spend single-use codes, and
the system must fail closed when validation or storage is unavailable. Phase 2
does not add Home Assistant integration or physical gate actuation.

## Decision

Implement the engine as `schimudtaccess.credentials` on top of the standard
library `sqlite3` driver and a new `schimudtaccess.db` helper:

- **Database and migrations.** One SQLite file at `SCHIMUDTACCESS_DATABASE_PATH`
  with foreign keys, WAL journaling, a 10 s busy timeout and explicit
  transactions. A `schema_migrations` table tracks applied sequential
  migrations (migration 0001 creates `credentials` and `audit_events`).
  Migrations run in one `BEGIN IMMEDIATE` transaction, are idempotent, and
  refuse a database containing unknown/newer migration versions. The admin
  service runs migrations at startup, logs failures, and keeps `/healthz`
  available; credential operations fail closed if storage is missing.
- **Credentials.** Credential IDs are UUIDs; tokens are 32 random bytes
  (`secrets.token_urlsafe(32)`, 43 URL-safe characters, 256 bits) stored only
  as their SHA-256 hex hash, matching the v1 scanner envelope (ADR 0006). The
  raw token is returned once in `IssuedCredential`, hidden from `repr`, with a
  `payload` property for later QR rendering. Types map to policies:
  `permanent` (no expiry/usage limit), `temporary` (requires `valid_until`),
  `single_use` (`max_uses=1`), `limited_use` (requires positive `max_uses`) and
  `recurring` (requires one or more local-time windows). `valid_until` is
  optional for single-use, limited-use and recurring credentials.
- **Validation.** `evaluate()` is read-only. Checks run in order: unknown
  credential, revoked, not yet valid, expired (`valid_until` exclusive), usage
  limit, access point permission, then recurring schedule. Recurring windows use
  `SCHIMUDTACCESS_TIMEZONE` (default `Asia/Bangkok`, verified infrastructure
  timezone), Python weekday numbering (Monday = 0) referring to the window's
  start day, end-exclusive times, and explicit overnight windows when end is
  earlier than start. `SCHIMUDTACCESS_ACCESS_POINT` defaults to the logical
  name `carport_gate`; it is not a Home Assistant entity ID.
- **Atomic redemption.** `redeem()` performs the lookup, validation, conditional
  usage increment (`use_count = use_count + 1` only when not revoked and under
  `max_uses`) and audit insert in a single `BEGIN IMMEDIATE` transaction. This
  serialises concurrent writers across connections/processes. Reserved usage is
  never refunded or automatically retried, so single-use credentials stay
  consumed even if a later gate command is ambiguous; administrators can review
  the audit trail. An unexpected storage failure rolls back and returns a
  denial with reason `engine_unavailable` (fail closed).
- **Audit log.** Every `redeem()` attempt, allowed or denied, writes an
  `audit_events` row: UTC timestamp, credential ID (nullable for unknown
  tokens), 12-character token fingerprint, access point, authorisation result,
  denial reason, and nullable gate command/confirmation columns reserved for
  Phase 3. Raw tokens/payloads are absent. `list_audit_events()` supports
  credential filtering and bounded limits. `SCHIMUDTACCESS_AUDIT_RETENTION_DAYS`
  (default 90) drives `prune_audit_events()`, invoked at startup; failures are
  logged without deleting data.

## Consequences

- Phase 2 needs no new dependencies (`sqlite3`, `zoneinfo` from Python 3.12).
- Phase 3 can call `evaluate()` for pre-checks, then `redeem()` to reserve usage
  atomically before requesting the gate command, and update the reserved gate
  columns when recording command/state outcomes.
- The scanner worker remains dry-run-only; its candidate token hashes now match
  the engine's storage format. No admin API/UI, OIDC, MQTT entities or gate
  adapters exist yet, and physical gate actuation remains disabled and
  unapproved.
- Static QR credentials remain bearer credentials that can be photographed,
  copied or shared; database/backup files contain token hashes and audit data
  and must be protected accordingly.
