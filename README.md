# SchimudtACCESS

Lightweight, self-hosted QR-based physical access control for the carport gate.

SchimudtACCESS continuously monitors an existing [go2rtc](https://github.com/AlexxIT/go2rtc)
camera stream, recognises QR credentials, validates them against a local credential
store and requests gate opening through Home Assistant — with no extra physical
hardware and no cloud services.

> **Status: Phase 0 — Discovery and feasibility.**
> The repository is bootstrapped, but no system has been validated against the real
> camera, go2rtc, Home Assistant or identity provider yet. Physical gate actuation
> must not be enabled without explicit approval. See [ROADMAP.md](ROADMAP.md).

## How it works

```text
Tapo D235 → go2rtc → FFmpeg → QR Scanner → Credential Validator ↔ SQLite
                                         → Access Controller → Home Assistant → Gate
```

The administration interface runs independently of the scanning worker. The full
requirements, phases and definition of done live in [ROADMAP.md](ROADMAP.md).

## Repository layout

```text
.
├── AGENTS.md              # Working agreement for humans and coding agents
├── ROADMAP.md             # Requirements, phases and definition of done
├── DECISIONS/             # Architecture Decision Records (ADRs)
├── docs/                  # Architecture, security, API, operations docs
│   └── discovery/         # Phase 0 findings (go2rtc, Home Assistant, camera tests)
├── src/schimudtaccess/    # Python package (modular monolith)
├── tests/                 # Automated test suite
├── pyproject.toml         # Project metadata, dependencies, tooling config
├── Makefile               # Common development commands
├── Dockerfile             # Non-root runtime image (includes FFmpeg)
├── compose.yaml           # Docker Compose / Portainer deployment
└── .env.example           # Example environment configuration
```

## Development

Prerequisites:

- [uv](https://docs.astral.sh/uv/) (manages Python 3.12 and dependencies)
- FFmpeg on `PATH` when running the scanner outside Docker (Phase 1+)
- Docker when building or running the container

```sh
uv sync                      # create .venv, install dependencies and generate uv.lock
cp .env.example .env         # local configuration; never commit .env
make run                     # start the admin service with reload on :8000
make check                   # lint + format check + type check + tests
```

Commit `uv.lock` after the first `uv sync` so builds and CI are reproducible.

Individual tasks are available through `make`: `install`, `test`, `lint`, `format`,
`typecheck`, `run`, `check`. Under the hood they call `uv run …`, e.g.
`uv run pytest`.

Verify the running service:

```sh
curl http://127.0.0.1:8000/healthz   # {"status":"ok"}
```

## Configuration

All configuration is supplied through environment variables (see `.env.example`
for the documented set of `SCHIMUDTACCESS_*` variables). Defaults are safe:
dry-run mode is on, and the administration service binds to localhost in
development. Entity IDs, RTSP URLs and credentials must come from Phase 0
discovery of the real infrastructure — do not invent them.

## Container deployment

```sh
docker compose up --build -d
```

The container runs as a non-root user, stores persistent data in `./data` on the
host and exposes the service on port 8000. Keep the interface reachable only from
the LAN/VPN; never expose it publicly. See the deployment runbook in `docs/` once
it is written.

## Security notes

SchimudtACCESS is a physical security system, not a convenience automation.

- Static QR credentials are **bearer credentials**: anyone who can photograph,
  copy or share a code can present it. Treat issued QR images accordingly.
- Credential tokens are stored only as hashes; raw tokens must never appear in
  logs, the database, MQTT or API responses after creation.
- Keep `.env`, the SQLite database and backups out of version control.
- Gate actuation is disabled by default (`SCHIMUDTACCESS_DRY_RUN=true`).

## Documentation

- [ROADMAP.md](ROADMAP.md) — objective, requirements, phases, definition of done
- [docs/](docs/README.md) — architecture, security, API and operations documentation
- [DECISIONS/](DECISIONS/README.md) — architecture decision records
- [AGENTS.md](AGENTS.md) — conventions and guardrails for contributors and agents
