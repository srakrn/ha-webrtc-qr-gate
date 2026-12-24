# Architecture

Status: Phases 3 (gate control/MQTT/access flow) and 4 (admin UI/OIDC)
implemented. The scanner defaults to dry-run, the default gate controller is a
mock, no OIDC client exists yet, and physical gate actuation remains
unapproved. This document covers the current modules and safety boundaries;
Phase 5 hardening remains pending.

## Runtime shape

```text
FastAPI admin service (src/schimudtaccess/main.py)
  ├─ lifespan: migrations + audit retention -> CredentialEngine
  ├─ /healthz (liveness only, no sensitive data)
  ├─ Admin web UI (src/schimudtaccess/web/, src/schimudtaccess/auth.py)
  │    ├─ /auth/login, /auth/callback, /auth/logout
  │    ├─ /admin dashboard, credentials, one-time QR/pass, audit
  │    └─ CSRF-protected forms, HMAC-signed sessions, OIDC group or local admin
  ├─ ScannerSupervisor (src/schimudtaccess/supervisor.py)
  │    └─ ScannerWorker (src/schimudtaccess/scanner/worker.py)
  │         ├─ FFmpegStreamSession -> go2rtc RTSP -> raw gray frames
  │         ├─ FrameBuffer (bounded, latest-frame)
  │         ├─ QrDetector (ZXing-C++, QR only) -> token hash only
  │         ├─ DuplicateSuppressor (per token-hash)
  │         └─ AccessController (src/schimudtaccess/access.py)
  │              ├─ CredentialEngine -> SQLite + audit log
  │              ├─ ActionSetStore -> SQLite/web-managed action sets
  │              ├─ CooldownStore -> SQLite claims per credential hash
  │              ├─ ActionDispatcher -> Home Assistant automation.trigger
  │              └─ Publisher -> MQTT discovery/events/state
  ├─ RuntimeState (thread-safe live status for UI/MQTT)
  └─ MqttPublisher + StatusReporter (optional when mqtt_host is set)

CLI dry-run/benchmark (python -m schimudtaccess.scanner)
  └─ ScannerWorker with a process-wide lock file (dry-run only)
```

The administration API stays responsive if the stream, scanner, Home Assistant,
MQTT broker or database fails. The embedded worker catches stream/session
errors, the CLI is a separate process, `/healthz` only returns liveness status,
and credential evaluation/redemption fail closed. The scanner remains dry-run
unless `dry_run=false`. Action sets are stored in SQLite and managed through the
admin web interface. A disabled or unavailable action set fails closed without
consuming a credential use. Physical actuation has not
been approved.

## Configuration

All settings come from `SCHIMUDTACCESS_*` environment variables through
`schimudtaccess.config.Settings` (`pydantic-settings`). Defaults are safe:
`dry_run=true`, no action configuration, `scanner_enabled=false`, 3 FPS,
640x480 aspect-preserved output, no scan region, software decoding, 45 s
startup timeout, 10 s stall timeout, 1-5 s reconnect backoff and 5 s duplicate
suppression window. The RTSP URL and tokens/secrets use `SecretStr`. RTSP must
point at go2rtc (never a direct camera connection).

Phase 2 settings: `timezone=Asia/Bangkok` (verified stack timezone), logical
`audit_retention_days=90`. Action settings:
`dispatch_in_flight_seconds=30`, `ha_url`, `ha_token`,
`ha_verify_tls=true`, `ha_timeout_seconds=5`, plus MQTT host/port/credentials/TLS,
discovery prefix `homeassistant`, topic prefix `schimudtaccess`, client ID and
publish interval. See `docs/actions.md`. Phase 4 settings:
`oidc_issuer`, `oidc_client_id`, `oidc_client_secret`, `oidc_redirect_uri`,
`oidc_admin_group`, `oidc_scopes`, `oidc_timeout_seconds`,
`session_secret` (>=32 chars), `session_cookie_name`,
`session_cookie_secure=true`, `session_max_age_seconds=28800`. See
`.env.example`; do not invent real endpoints, client IDs, groups or secrets.

## Video ingestion

- One `FFmpeg` subprocess per stream session, started with `-nostdin`,
  `-rtsp_transport tcp`, `-an`, `-sn`, `-dn`, optional `-hwaccel`, an `fps`
   filter at `scan_fps`, optional `lenscorrection`, optional full-frame pixel
   `crop`, aspect-preserving `scale`/`pad` to `scan_width`×`scan_height`, and
   `rawvideo`/`gray` output to stdout. Frames are never written to disk.
- Lens correction is off by default. Set `SCHIMUDTACCESS_SCAN_LENS_CORRECTION`
  to `true` and tune `SCHIMUDTACCESS_SCAN_LENS_K1` and
  `SCHIMUDTACCESS_SCAN_LENS_K2` for the stream. The relative optical center
  (`SCHIMUDTACCESS_SCAN_LENS_CX`, `SCHIMUDTACCESS_SCAN_LENS_CY`) defaults to
  `(0.5, 0.5)`. FFmpeg applies the bilinear correction at stream resolution
  after sampling. If `SCHIMUDTACCESS_SCAN_REGION` is set, recheck its
  coordinates against the corrected frame before relying on it.
- The admin **Lens correction** page can save an override for the five lens
  settings. The embedded scanner and standalone CLI load the saved override
  from SQLite on scanner start, so a running worker needs to be stopped and
  started to pick it up. **Use environment settings** removes the override.
  The approximate, side-by-side preview uses an uncropped still selected in
  the browser. The preview image is never sent to the server.
- A reader thread copies fixed-size gray frames into a bounded `FrameBuffer`
  (default capacity 1). Publishing beyond capacity discards the oldest frame and
  increments a drop counter; the worker discards frames older than
  `stale_frame_seconds` before scanning.
- `FFmpegStreamSession.close()` terminates (then kills if needed) and reaps the
  subprocess and joins its threads before returning. `ScannerWorker` closes one
  session before starting the next, so FFmpeg processes cannot overlap within a
  worker. `ScannerSupervisor` and the CLI take an advisory `flock` lock next to
  the database (`scanner.lock`) to prevent duplicate workers. The supervisor
  supports runtime enable/disable from the dashboard and MQTT switch.
- Reconnect handling triggers on EOF/process exit, startup timeout, or stall
  timeout, with bounded exponential backoff. Backoff resets after a stream stays
  healthy for `healthy_stream_seconds`. Nothing is queued across outages.
- `ScannerWorker` reports session/frame/candidate lifecycle events to an
  optional observer; `RuntimeState` uses these for camera connectivity,
  measured FPS and last successful scan, ignoring observer failures.

## Recognition and duplicate suppression

- `QrDetector` runs ZXing-C++ with `BarcodeFormat.QRCode` only (rotation,
  downscale and inversion tried). It accepts legacy
  `schimudtaccess:v1:<32-128 token chars>` and compact
  `sa:v2:<22-128 token chars>` payloads (ADR 0006/0010). Decoded text is
  never navigated to or executed. Unrelated QR content is counted and reduced
  to a domain-separated SHA-256 fingerprint for deduplicated generic QR
  notification (ADR 0022); the decoded payload is not retained or published.
- Parsing immediately hashes the token with SHA-256. `CredentialCandidate`
  carries only `token_hash`; logs use its 12-character fingerprint. Raw tokens
  are not logged, stored, or passed to the handler.
- `DuplicateSuppressor` emits a token hash once on first appearance and keeps
  suppressing it while visible (brief missed frames are tolerated). It re-arms
  only after scanned frames show absence for `duplicate_suppression_seconds`.
  Generic QR fingerprints use a separate suppressor with the same window.
  Stream interruptions reset any incomplete absence window.
- Worker statistics (`WorkerStats`) count frames received/scanned, bounded
  buffer drops, stale drops, unrelated QR codes, generic QR emissions and
  duplicates, duplicates suppressed, candidates emitted, scan FPS, detector
  time, reconnects and handler errors. The CLI prints these with self/child
  CPU and max RSS figures; no sensitive values are included.

## Credential engine (Phase 2)

- **Storage and migrations.** `schimudtaccess.db.Database` opens a fresh SQLite
  connection per operation with foreign keys, WAL journaling, a 10 s busy
  timeout and `0600` file permissions. Migration 0001 creates `credentials`,
  `audit_events` and indexes; migration 0002 extends audit denial reasons for
  gate safety checks. `schema_migrations` records versions.
  `Database.migrate()` applies pending migrations in one `BEGIN IMMEDIATE`
  transaction, is idempotent, and refuses unknown/newer versions. The FastAPI
  lifespan runs migrations and audit-retention pruning at startup; failures are
  logged and operations fail closed.
- **Credential creation.** `CredentialEngine.create_credential()` validates
  names, notes and type policies, then returns an
  `IssuedCredential` containing the stored credential metadata and the raw
  token exactly once (`repr` redacts the token) plus a `payload` property for
  QR rendering. New tokens use 18 random bytes via
  `secrets.token_urlsafe(18)` (24 characters, 144 bits) in the compact
  `sa:v2:<token>` envelope; only their SHA-256 hex hash is stored, matching
  the scanner's `CredentialCandidate.token_hash`. Legacy v1 tokens/codes
  remain valid.
- **Types.** `permanent` (no usage limit; optional `valid_until`), `temporary`
  (requires `valid_until`), `single_use` (`max_uses=1`), `limited_use`
  (requires positive `max_uses`) and `recurring` (requires one or more
  windows). `valid_until` is optional for every non-temporary credential type.
  Unknown IDs raise `CredentialNotFoundError`; `revoke_credential()` sets
  `revoked_at` idempotently.
- **Validation order and recurring schedules.** `evaluate()` is read-only and
  checks unknown credential, revoked, not yet valid, expired (`valid_until`
  exclusive), usage limit, access-point permission, then recurring schedule.
  Recurring windows use `timezone` (default `Asia/Bangkok`), Python weekday
  numbering (Monday = 0) for the window's start day, end-exclusive times, and
  cross-midnight windows when end is earlier than start.
- **Atomic redemption.** `redeem()` validates, increments `use_count` with a
  conditional `UPDATE` and inserts an audit row inside one `BEGIN IMMEDIATE`
  transaction, with expiry and schedule checked after acquiring the write lock.
  Concurrent redemptions cannot double-spend; usage is never
  refunded automatically so an ambiguous gate command cannot replay a
  consumed single-use credential. Storage failures roll back and return a
  fail-closed `engine_unavailable` denial.
- **Audit log.** Every redemption and `record_denial()` call writes a row with
  UTC timestamp, credential ID (null for unknown tokens), 12-character
  fingerprint, authorisation result and denial reason.
  `action_dispatches` / `action_attempts` record each configured action and its
  result; `audit_summary()` supplies counters; `list_audit_events()` filters by
  credential and bounded limit; `prune_audit_events()` enforces
  `audit_retention_days` on startup. Raw tokens and payloads are never stored
  or logged.

## Configurable actions and access flow (ADR 0013)

- `ActionSetStore` manages validated action sets, ordered Home Assistant
  automation IDs, cooldowns, enable flags and failure bindings in SQLite through
  authenticated, CSRF-protected admin forms. Updates are transactional and a
  scan pins an immutable plan before dispatch. Only `ha_automation` actions are
  currently supported.
- `AccessController` evaluates credentials and resolves the credential's action
  set before reserving anything. An authorised scan claims a persistent SQLite
  cooldown/in-flight row keyed by credential hash, atomically redeems usage,
  dispatches the pinned action plan and records each result. Known denials can
  dispatch a configured failure action set under the same cooldown mechanism,
  subject to a persistent global budget on failure-action invocations.
  Deduplicated generic QR detections publish a structured event and may
  dispatch an optionally bound notification action set under a per-fingerprint
  cooldown and the same global failure-action budget; they create no credential
  audit row and never retain or execute payload content. Missing action sets
  fail closed without consuming usage. Dry-run and suppressed scans dispatch
  nothing; suppressed scans also consume no use and add no denial audit row.
- `ActionDispatcher` records the dispatch intent before invoking anything, then
  calls each automation once in order. Rejection or an ambiguous result stops
  the remaining actions, which are recorded as skipped. There is no retry,
  rollback, automatic close or command queue. A crash leaves unfinished attempts
  visibly `pending`.
- `HttpAutomationClient` calls only Home Assistant's `automation.trigger`. HTTP
  2xx is accepted, 4xx rejected, and 5xx/transport failures are ambiguous. The
  eventual automation result is outside this service's control. The admin UI
  exposes CSRF-protected **Test connection** (`GET /api/` read-only) and
  **Test saved action** controls; manual action tests use the same client once
  per automation in order and skip credential usage, cooldowns, the failure
  budget and the dispatch ledger.
- `RuntimeState` tracks scanner/stream/HA/service health, FPS, last scan,
  authorised/denied counters/timestamps and the last action result for the
  dashboard and MQTT.

## MQTT and Home Assistant entities (Phase 3)

- `MqttPublisher` is disabled when `mqtt_host` is empty. It uses `paho-mqtt`
  with LWT availability (`<prefix>/availability`), retained Home Assistant
  discovery configs and retained state topics under `<prefix>/...`; a periodic
  `StatusReporter` publishes snapshots.
- Discovery exposes scanner availability, camera stream availability, scanner
  FPS, last successful scan, last authorised/denied access, total
  successful/denied accesses, service health, HA connectivity, last action
  timestamp/result and a scanner enable/disable switch. The switch command
  topic `<prefix>/scanner/enabled/set` (ON/OFF) toggles the supervisor.
- Structured JSON events are published on `<prefix>/event/access` with audit
  event ID, timestamp, credential ID/name, authorisation result, denial reason,
  action set, overall action result and per-action attempts. Deduplicated
  generic QR detections publish JSON on `<prefix>/event/generic_qr` with only a
  non-reversible QR fingerprint, timestamp and optional action set/result and
  attempts. Raw tokens and decoded QR payloads are never published.

## Administration UI and authentication (Phase 4)

- Server-rendered FastAPI + Jinja2 pages with inline responsive CSS and no
  frontend framework or external assets: dashboard (`/admin`), credentials
  list/create/revoke/regenerate/detail (including expiry configuration at
  creation and post-creation for all credential types, plus token rotation
  that immediately invalidates old QR codes), one-time created credential page
  with QR PNG and visitor pass downloads, and filterable audit log
  (`/admin/audit`). All mutating forms require the per-session CSRF token.
  One-time QR/pass downloads are CSRF-protected POST form submissions that
  return `Content-Disposition: attachment` responses (not mobile-unfriendly
  `data:` download links).
- OIDC login uses Authorization Code + PKCE S256, signed state/nonce cookie,
  token exchange via `httpx` with `client_secret_basic`, ID-token validation
  against JWKS with asymmetric algorithms only (issuer/audience/expiry/nonce/
  required claims), optional userinfo merge with subject consistency check,
  and mandatory membership of `oidc_admin_group`. Tests use an in-process fake
  OIDC provider; the real client is not created yet.
- Explicit local mode signs in a single configured administrator. It uses
  a salted scrypt password hash and optional TOTP (PyOTP). SQLite persists the
  login attempt budget and prevents reusing an accepted TOTP time step. See
  [ADR 0012](../DECISIONS/0012-local-admin-authentication.md).
- Session cookies are HMAC-SHA256 signed using `session_secret` (with a
  separate derived key in local mode), `HttpOnly`, `SameSite=Lax`, `Secure` by
  default, and expire. `next` redirects are limited to local relative paths.
  Incomplete configuration for the selected mode disables admin access;
  `/healthz` is unchanged.
- QR PNGs are produced by existing `zxing-cpp` plus a small standard-library
  PNG encoder at error-correction level `L`; the compact v2 payload yields a
  25-module QR (33x33 including ZXing's quiet zone), exported at compact
  scale/size with SVG export also available and inline SVG in visitor passes.
  The raw token/payload is shown only once at creation. Visitor passes are
  self-contained downloadable HTML with inline CSS/logo/QR (no admin
  navigation, no external network assets) and a 1080×1920 phone-screen PNG
  composed with Pillow from the `zxing-cpp` matrix using the bundled Google
  Sans variable font (with system fallback); both formats size the QR as large
  as fits without scrolling/overflow, and are not persisted; after creation
  they cannot be regenerated except by rotating the token on the credential
  (revoke and reissue the pass).
- Dashboard calls gate health and shows scanner/camera/HA/service status,
  counters, recent audit events, active credential count and process/host
  resource figures.

## Phase boundaries and risks

- **Optical validation is still unverified.** The Phase 0 waiver (ADR 0002)
  requires Phase 1 dry-run validation with printed cards and phone displays in
  daylight and at night on the actual D235/go2rtc stream. Physical gate
  actuation remains disabled and unapproved.
- The existing `tapo_d235_sd` go2rtc stream was slow to start and dropped in
  Phase 0; Phase 1 measures this rather than assuming the 15 s recovery target
  is met (see `docs/benchmarks.md`).
- Hardware decoding is configured as an optional FFmpeg argument only; the
  scanner VM has no `/dev/dri`, so software decode is the verified path.
- MQTT broker credentials are not configured; MQTT publishing is best-effort
  and does not queue gate commands. OIDC deployments still require an approved
  client, group and redirect URI.
- Rate limiting of repeated invalid credential scans, security review,
  failure-injection/soak testing, backup/recovery runbooks and physical
  actuation approval remain Phase 5 work.
