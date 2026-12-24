# Architecture Decision Records

This directory contains the project's Architecture Decision Records (ADRs) in the
[Nygard format](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions).

- Records are numbered sequentially: `NNNN-kebab-case-title.md`.
- Never edit the substance of an accepted record; supersede it with a new record instead.
- Use `template.md` as a starting point.

## Index

| ADR | Title | Status |
|---|---|---|
| [0001](0001-record-decisions.md) | Record architecture decisions | Accepted |
| [0002](0002-defer-optical-validation-for-v0.md) | Defer optical validation for v0 | Accepted |
| [0003](0003-use-d235-sd-stream-for-v0.md) | Use the existing D235 SD stream for v0 | Accepted |
| [0004](0004-use-carport-gate-cover-for-gate-control.md) | Use cover.carport_gate for gate commands and state | Superseded by 0013 |
| [0005](0005-phase-1-scanner-pipeline.md) | Phase 1 scanner uses FFmpeg raw frames, ZXing-C++ and dry-run only | Accepted |
| [0006](0006-v1-credential-payload-envelope.md) | v1 QR credential payload envelope | Accepted |
| [0007](0007-phase-2-credential-engine.md) | Phase 2 credential engine: SQLite, atomic redemption and audit log | Superseded in part by 0019 |
| [0008](0008-phase-3-gate-control-and-mqtt.md) | Phase 3 gate control, access flow and MQTT integration | Superseded in part by 0013 |
| [0009](0009-phase-4-admin-ui-oidc.md) | Phase 4 server-rendered admin UI and OIDC authentication | Accepted |
| [0010](0010-compact-v2-qr-payload.md) | Compact v2 QR payload and lower-density QR rendering | Accepted |
| [0011](0011-admin-lens-calibration.md) | Admin lens calibration and local still preview | Accepted |
| [0012](0012-local-admin-authentication.md) | Local admin authentication and optional TOTP | Accepted |
| [0013](0013-configurable-scan-actions.md) | Configurable scan actions and persistent cooldowns | Superseded in part by 0014 |
| [0014](0014-database-web-actions-without-access-points.md) | Web-managed action sets without access points | Accepted |
| [0015](0015-global-failure-action-budget.md) | Bound failure-action invocations with a persistent global budget | Superseded in part by 0016 |
| [0016](0016-web-configured-failure-budget.md) | Configure the failure-action budget in the web interface | Accepted |
| [0017](0017-visitor-pass-png.md) | Phone-sized visitor passes with PNG download | Superseded in part by 0020 |
| [0018](0018-regenerate-qr-credentials.md) | Regenerate QR credentials by rotating token hashes | Accepted |
| [0019](0019-optional-expiry-for-all-credentials.md) | Optional expiry for all credential types | Accepted |
| [0020](0020-bundle-google-sans-font.md) | Bundle Google Sans for visitor pass PNG rendering | Accepted |
| [0021](0021-post-attachment-downloads.md) | Serve issued QR/pass downloads as HTTP attachment responses | Accepted |
| [0021](0021-admin-home-assistant-tests.md) | Admin tests for Home Assistant connection and saved actions | Accepted |
| [0022](0022-generic-qr-notifications.md) | Deduplicated generic QR notifications via configured actions and MQTT | Accepted |
