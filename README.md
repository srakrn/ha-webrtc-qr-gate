# SchimudtACCESS

Lightweight, self-hosted QR-based physical access control for the carport gate.

SchimudtACCESS continuously monitors an existing [go2rtc](https://github.com/AlexxIT/go2rtc)
camera stream, recognises QR credentials, validates them against a local credential
store and requests gate opening through Home Assistant — with no extra physical
hardware and no cloud services.

> **Status: Phases 3 & 4 — Access flow, Home Assistant/MQTT and admin UI.**
> The scanner worker feeds an access controller that validates credentials
> atomically, checks gate safety state, issues explicit open-only Home Assistant
> commands (mock controller by default) and records submission separately from
> confirmed opening. MQTT discovery/events and a server-rendered admin UI with
> OIDC authentication cover dashboard, credentials, visitor passes and audit
> logs. The default remains dry-run, physical gate actuation is unapproved,
> optical validation remains unverified and the real OIDC/MQTT configuration
> still requires approval. See [ROADMAP.md](ROADMAP.md) and
> [DECISIONS/](DECISIONS/README.md).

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
│   ├── scanner/           # Phase 1 scanner worker, detector and CLI
│   ├── credentials/       # Phase 2 credential engine, tokens and audit types
│   ├── access.py          # Phase 3 access controller and gate command flow
│   ├── gate.py            # Mock / Home Assistant / fail-closed gate adapters
│   ├── publisher.py       # Phase 3 MQTT discovery, state and events
│   ├── auth.py            # Phase 4 OIDC login, sessions and CSRF
│   ├── web/               # Phase 4 admin routes and Jinja2 templates
│   └── db.py              # SQLite schema, migrations and connections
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
make scan                    # dry-run scanner worker
make benchmark               # 60 s dry-run scanner with JSON stats
make check                   # lint + format check + type check + tests
```

Commit `uv.lock` after the first `uv sync` so builds and CI are reproducible.

Individual tasks are available through `make`: `install`, `run`, `scan`,
`benchmark`, `test`, `lint`, `format`, `typecheck`, `check`. Under the hood they
call `uv run …`, e.g. `uv run pytest` or
`uv run python -m schimudtaccess.scanner --duration 60 --json`.

The scanner requires `SCHIMUDTACCESS_RTSP_URL` to point at the go2rtc RTSP
stream (never the camera directly) and `SCHIMUDTACCESS_DRY_RUN=true`. It prints
only hashed token fingerprints and never logs raw QR payloads. See
[docs/architecture.md](docs/architecture.md) and
[docs/benchmarks.md](docs/benchmarks.md).

Verify the running service:

```sh
curl http://127.0.0.1:8000/healthz   # {"status":"ok"}
```

## Configuration

All configuration is supplied through environment variables (see `.env.example`
for the documented set of `SCHIMUDTACCESS_*` variables). Defaults are safe:
dry-run mode is on, the gate controller is `mock`, the scanner is disabled,
 MQTT is off until a host is configured, and the admin UI fails closed until
 the selected authentication mode is configured. Entity IDs, RTSP URLs, OIDC client values
and credentials must come from real infrastructure — do not invent them.

The admin interface is served by `make run` at `http://127.0.0.1:8000/admin`.
OIDC is the default. See [docs/api.md](docs/api.md),
[docs/architecture.md](docs/architecture.md) and
[docs/home-assistant.md](docs/home-assistant.md).

### Local admin sign-in

Local mode supports one environment-configured administrator without an OIDC
client. From a checkout (`uv run python ...`) or the running app container
(`python ...`), generate a hash using the interactive password prompt:

```sh
uv run python -m schimudtaccess.local_auth hash-password
```

Set these variables in the app's environment or in the Portainer stack, then
recreate the app container:

```dotenv
SCHIMUDTACCESS_AUTH_MODE=local
SCHIMUDTACCESS_LOCAL_USERNAME=admin
SCHIMUDTACCESS_LOCAL_PASSWORD_HASH=<paste generated hash>
SCHIMUDTACCESS_SESSION_SECRET=<set a random secret of at least 32 characters>
```

Generate a session secret with `openssl rand -hex 32`.

For MFA, run `uv run python -m schimudtaccess.local_auth new-totp-secret`.
In Google Authenticator, choose **Enter a setup key** and use the generated
key with **Time based**. Set the same key in
`SCHIMUDTACCESS_LOCAL_TOTP_SECRET` and recreate the container. Leave that
variable blank if you do not want MFA. The key is private; store it securely
and keep the Docker host clock synchronized. If you lose the authenticator,
replace the key using the stack configuration.

Open `/admin` through LAN/VPN-only HTTPS, with secure session cookies enabled.
For HTTP testing on loopback through an SSH tunnel, you can temporarily set
`SCHIMUDTACCESS_SESSION_COOKIE_SECURE=false`. Restore the secure setting for HTTPS.

## Container deployment

```sh
docker compose up --build -d
```

The container runs as UID `10001`, stores its database in the Compose `data`
volume and publishes `127.0.0.1:8000` by default. To bind directly to a LAN/VPN
address, set `SCHIMUDTACCESS_COMPOSE_BIND_IP` to that host address.

**Upgrading an existing Compose deployment:** before starting the new
configuration, set `SCHIMUDTACCESS_COMPOSE_DATA_SOURCE=./data` in `.env` to
keep the existing database and audit history. Any bind-mounted data directory
must be writable by UID `10001`. Compose checks `/readyz` for storage readiness;
`/healthz` checks process liveness.

## Security notes

SchimudtACCESS is a physical security system, not a convenience automation.

- Static QR credentials are **bearer credentials**: anyone who can photograph,
  copy or share a code can present it. Treat issued QR images accordingly.
- Credential tokens are stored only as hashes; raw tokens must never appear in
  logs, the database, MQTT or API responses after creation.
- Credential redemption is atomic and audit-logged; database migrations run on
  service startup. Audit retention is configurable via
  `SCHIMUDTACCESS_AUDIT_RETENTION_DAYS`.
- Keep `.env`, the SQLite database and backups out of version control.
- Action dispatch is disabled by default (`SCHIMUDTACCESS_DRY_RUN=true`).
  Configure Home Assistant action sets in the admin web interface (`docs/actions.md`). The service
  invokes each action once, never retries, and records every attempt. It can
  only report that Home Assistant accepted an automation trigger; what the
  automation does, including any physical gate movement, remains trusted Home
  Assistant configuration. Credentials have no location permission; they
  authorise a validity/schedule check and select one action set.
- Each credential has a persistent cooldown. A repeated scan within the action
  set's cooldown, or while a dispatch is still in flight, does not consume a use
  or invoke another action, including after a service restart. Failure-action
  automations also have a persistent global invocation budget, managed in the
  admin interface, so unique fake credentials cannot trigger them without
  limit.
- The admin UI defaults to OIDC with admin-group membership. Local mode uses
  a password hash and optional TOTP. Both modes use CSRF protection and signed
  `HttpOnly` cookies, and fail closed when unconfigured.
- QR credentials accept the compact `sa:v2:<token>` envelope for new
  credentials and legacy `schimudtaccess:v1:<token>` codes (ADR 0006/0010); the
  scanner never executes decoded content. Unrelated QR codes are reduced to a
  non-reversible fingerprint for optional deduplicated generic QR notification
  and MQTT events, subject to the same global failure-action budget as failure
  rules.

## Documentation

- [ROADMAP.md](ROADMAP.md) — objective, requirements, phases, definition of done
- [docs/](docs/README.md) — architecture, security, API and operations documentation
- [DECISIONS/](DECISIONS/README.md) — architecture decision records
- [AGENTS.md](AGENTS.md) — conventions and guardrails for contributors and agents
