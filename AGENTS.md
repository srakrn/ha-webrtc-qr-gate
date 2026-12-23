# AGENTS.md

Working agreement for anyone (human or coding agent) contributing to SchimudtACCESS.
Read this file, [ROADMAP.md](ROADMAP.md) and the current phase before changing code.

## Before you start

1. Read [ROADMAP.md](ROADMAP.md) — it is the source of truth for requirements.
2. Read recent records in [DECISIONS/](DECISIONS/README.md).
3. Check [docs/discovery/](docs/discovery/README.md) for verified infrastructure facts.

## Current state and phase gate

- The project is in **Phase 0: Discovery and feasibility**. The repo is bootstrapped
  with a runnable placeholder service (`/healthz` only).
- Do **not** proceed with full system development until optical feasibility has been
  validated on the actual camera in daylight and at night.
- Phase 0 findings belong in `docs/discovery/`; never guess infrastructure details.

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
- Never navigate to or execute decoded QR content; ignore unrelated QR codes.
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

## Commands

```sh
uv sync                      # install dependencies and generate uv.lock (commit it)
make test                    # uv run pytest
make lint                    # ruff check + ruff format --check
make format                  # ruff check --fix + ruff format
make typecheck               # mypy (strict on src/)
make check                   # lint + typecheck + test
make run                     # uvicorn schimudtaccess.main:app --reload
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
