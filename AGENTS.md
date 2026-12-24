# AGENTS.md

Working agreement for anyone (human or coding agent) contributing to SchimudtACCESS.
Read this file, [ROADMAP.md](ROADMAP.md) and the current phase before changing code.

## Before you start

1. Read [ROADMAP.md](ROADMAP.md) — it is the source of truth for requirements.
2. Read recent records in [DECISIONS/](DECISIONS/README.md).
3. Check [docs/discovery/](docs/discovery/README.md) for verified infrastructure facts.

## Current state and phase gate

- The project has **Phases 3 and 4 implemented**, with the gate-specific action
  flow replaced by configurable actions (ADR 0013/0014): the server-rendered
  admin UI with OIDC/local authentication (ADR 0009/0012), MQTT publishing and
  database-backed action sets managed in the web interface. Access points have
  been removed. Phase 0 discovery is in `docs/discovery/`; ADR 0002 waived optical
  validation for v0 on the assumption QR recognition works, but the assumption
  is still unverified.
- The scanner worker consumes go2rtc RTSP only, decodes QR codes with
  ZXing-C++, suppresses duplicate scans, reconnects, and accepts legacy
  `schimudtaccess:v1:<token>` and compact `sa:v2:<token>` payloads (see
  ADR 0005/0006/0010). It defaults to `dry_run=true`; no physical gate
  actuation is approved. With `dry_run=false`, authorised scans invoke the
  assigned action set and its Home Assistant automation triggers exactly once.
  Failure-action invocations, including optional generic QR notifications, are
  bounded by a persistent global per-window budget configured in the admin
  interface; excess attempts are recorded as throttled without invoking HA.
- The credential engine (`schimudtaccess.credentials` and `schimudtaccess.db`)
  provides SQLite migrations, secure token issuance (hashes only), credential
  types and validation, expiry/revocation/usage limits, recurring windows,
  atomic redemption and audit logging (ADR 0007).
- The action flow (`schimudtaccess.actions`, `action_dispatch`, `access`,
  `publisher`, `runtime`, `supervisor`) resolves server-side action sets,
  atomically claims persistent per-credential cooldowns, reserves usage, invokes
  each Home Assistant automation at most once without retry, audits every
  attempt, publishes MQTT discovery/state/events, and tracks scanner status.
  MQTT is disabled until `SCHIMUDTACCESS_MQTT_HOST` is set. Automations can do
  anything in Home Assistant; the service cannot guarantee open-only effects.
- The admin UI (`schimudtaccess.web`, `auth`) serves dashboard, credential
  management, one-time QR/visitor passes and audit log under `/admin`, guarded
  by OIDC + admin group + CSRF. Admin routes fail closed (503) until a real
  OIDC client, redirect URI, admin group and session secret are configured.
- Do **not** enable physical gate actuation without explicit approval. Optical
  feasibility with printed cards and phone displays in daylight and at night
  must be demonstrated and approved before relying on recognition physically.
- Phase 1 dry-run findings and measurements belong in `docs/benchmarks.md` and
  `docs/architecture.md`; never invent infrastructure details. Phase 5
  hardening (security review, rate limiting, failure/soak tests, recovery
  runbook, physical actuation approval) remains pending.

## Non-negotiable safety rules

These are physical-security invariants. Do not violate them for convenience or tests
that touch real infrastructure.

- Never actuate the physical gate during development without **explicit approval**.
- Do not modify existing go2rtc, Home Assistant, identity provider or network
  configurations without approval.
- Do not invent entity IDs, RTSP URLs, hostnames, credentials or other infrastructure
  details; leave placeholders and report the blocker.
- Use an explicit open command, never a blind toggle. Never automatically close the gate.
- Do not queue or retry gate-opening commands during outages or after ambiguous results.
- Do not actuate repeatedly while the same QR code remains visible (duplicate suppression).
- Fail closed when validation or required safety checks are unavailable.
- Credential redemption must be atomic; single-use codes must never redeem twice, including
  concurrently.
- Store token hashes, never plaintext tokens; never log, publish (MQTT) or return raw
  tokens after creation. Never persist video frames by default.
- Never navigate to or execute decoded QR content; unrelated QR codes may only
  be reduced to a non-reversible fingerprint for deduplicated notification and
  must never be treated as credentials.
- Keep the admin service LAN/VPN-only by default; protect admin endpoints against
  unauthorised access and CSRF; health endpoints must not leak sensitive information.
- Do not commit `.env`, real secrets, database files or captured data.

## Stack and architecture boundaries

- Python 3.12+, managed with `uv`. Do not add dependencies without checking existing
  infrastructure docs and the roadmap constraints first.
- Modular monolith: FastAPI administration service, SQLite with schema migrations,
  ZXing-C++ for QR recognition, FFmpeg over RTSP from **go2rtc only** (never a direct
  camera connection), Home Assistant via MQTT and/or REST.
- No unnecessary microservices, message brokers, AI models or frontend frameworks.
- Prefer standard library and small, boring solutions; keep the admin interface
  independent of the scanning worker.

## Version control

- Commit early and commit often. Keep each commit small and focused on one logical
  change, fix, decision or phase milestone; do not bundle multiple phases into one
  commit.
- Commit once a change is verified (tests/lint/typecheck as applicable) and the
  working tree is free of unrelated edits.
- Never commit `.env`, real secrets, database files, captured frames/data or
  temporary preview artifacts.

## Commands

```sh
uv sync                      # install dependencies and generate uv.lock (commit it)
make test                    # uv run pytest
make lint                    # ruff check + ruff format --check
make format                  # ruff check --fix + ruff format
make typecheck               # mypy (strict on src/)
make check                   # lint + typecheck + test
make run                     # uvicorn schimudtaccess.main:app --reload
make scan                    # dry-run scanner worker (python -m schimudtaccess.scanner)
make benchmark               # 60 s dry-run with JSON stats and resource usage
docker compose up --build    # container smoke test
```

## Coding conventions

- `src/` layout; package `schimudtaccess`; tests in `tests/`.
- Full type annotations; `mypy --strict` must pass on `src/`.
- Formatting and linting are enforced by Ruff (line length 100, Python 3.12 target).
- Configuration comes from environment variables via a settings model
  (`pydantic-settings`), documented in `.env.example`. No hardcoded secrets,
  entity IDs or endpoints.
- Keep changes small and focused; add tests for new behaviour, especially credential
  validation, concurrency and failure scenarios.
- Prefer explicit, readable code over clever abstractions.

## Recording decisions and blockers

- Record significant architectural decisions as ADRs in `DECISIONS/` using
  `DECISIONS/template.md` and the next sequential number.
- Do not rewrite accepted ADRs; supersede them with a new one.
- Report blockers, open questions and unverified assumptions instead of silently
  choosing infrastructure details.

## Definition of done

Work is only complete when the relevant items in the ROADMAP's Definition of Done
(§12) are met and verified. Report measured results; never claim targets are met
without benchmarks or tests.
