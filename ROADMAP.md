# SchimudtACCESS

## 1. Objective

Develop a lightweight, self-hosted QR-based physical access control system that replaces the planned RFID/NFC infrastructure.

The system shall continuously monitor an existing go2rtc camera stream, recognise QR credentials, validate their access permissions and open the carport gate through Home Assistant.

No additional physical hardware or cloud services shall be required.

## 2. Technical stack

- **Backend:** Python 3.12+ with uv for dependency management.
- **Video ingestion:** FFmpeg over RTSP.
- **QR recognition:** ZXing-C++ Python bindings.
- **API:** FastAPI.
- **Database:** SQLite with schema migrations.
- **Frontend:** Lightweight, responsive web interface.
- **Home Assistant integration:** MQTT or REST API.
- **Deployment:** Docker Compose, compatible with Portainer.
- **Authentication:** OIDC-compatible, preferably integrated with the existing Schimudt identity provider.

Avoid unnecessary microservices, message brokers, AI models and frontend frameworks. Prefer a modular monolith.

## 3. System architecture

```text
Tapo D235
    |
  go2rtc
    |
  FFmpeg
    |
 QR Scanner
    |
 Credential Validator <--> SQLite
    |
 Access Controller
    |
 Home Assistant
    |
 Carport Gate
```

The administration interface shall operate independently of the scanning worker so that stream failures do not render credential management unavailable.

## 4. Video ingestion and recognition

Implement a configurable video scanning worker.

Requirements:

- Consume an existing go2rtc RTSP stream.
- Do not establish a separate direct connection to the camera.
- Default to scanning at 3 FPS.
- Support configurable resolution and region of interest.
- Support both HD and SD streams.
- Automatically reconnect after stream interruption.
- Implement bounded frame buffering, discarding stale frames.
- Prevent duplicate FFmpeg processes.
- Support optional hardware-accelerated decoding.
- Detect QR codes displayed on mobile phones and printed on paper.
- Ignore unrelated QR codes.
- Never navigate to or execute decoded QR content.
- Do not persist video frames by default.

Before implementing the full system, validate optical recognition using the actual camera under daylight and night-time conditions.

## 5. Credential management

Support the following credential types:

| Type | Description |
|---|---|
| Permanent | Valid until revoked |
| Temporary | Valid within a specified time window |
| Single-use | Invalid after successful redemption |
| Limited-use | Valid for a specified number of accesses |
| Recurring | Valid during configured days and time windows |

Each credential shall contain:

- Unique identifier
- Human-readable name
- Cryptographically secure random token
- Validity start and end
- Maximum usage count
- Current usage count
- Permitted access points
- Recurring access restrictions, if applicable
- Creation timestamp
- Revocation timestamp
- Last successful access timestamp
- Optional notes

Use opaque, cryptographically random tokens with at least 128 bits of entropy. Store token hashes rather than plaintext tokens.

QR credentials must not contain Home Assistant credentials, internal URLs or gate-control commands.

Credential validation and usage reservation must be atomic to prevent concurrent redemption.

## 6. Access control

Upon QR recognition:

1. Validate the credential format.
2. Look up the credential securely.
3. Verify validity, expiry, revocation and usage limits.
4. Verify permission for the requested access point.
5. Apply duplicate-scan suppression.
6. Check gate state and applicable safety conditions.
7. Atomically reserve the credential usage.
8. Request gate opening through Home Assistant.
9. Record the command result and, where available, confirm the gate state.
10. Finalise the access transaction.

Additional requirements:

- Use an explicit open command, never a blind toggle.
- Never automatically close the gate.
- Preserve existing gate safety mechanisms.
- Do not repeatedly actuate the gate while the same QR code remains visible.
- Do not queue gate-opening commands during outages.
- Do not retry an ambiguous gate command automatically.
- Fail closed when credential validation or required safety checks are unavailable.
- Distinguish successful command submission from confirmed physical gate opening.
- Handle ambiguous single-use redemption outcomes conservatively and expose them for administrator review.

## 7. Home Assistant integration

Discover the existing gate entities and control mechanisms before implementation. Do not assume entity IDs.

Expose the following information to Home Assistant, preferably through MQTT discovery:

- Scanner availability
- Camera stream availability
- Scanner processing FPS
- Last successful scan timestamp
- Last authorised access
- Last denied access
- Total successful accesses
- Total denied accesses
- Service health
- Scanner enable/disable control

Publish structured access events suitable for Home Assistant and Node-RED automations.

Potential automation use cases:

- Notify household members when a visitor arrives.
- Announce authorised access through the house PA system.
- Temporarily disable QR access.
- Correlate access events with camera recordings.

Do not publish raw credential tokens to MQTT.

## 8. Administration interface

Implement a responsive interface suitable for desktop and mobile devices.

### Dashboard

- Scanner status
- Camera connectivity
- Home Assistant connectivity
- Recent access events
- Active credentials
- System resource utilisation

### Credential management

- Create credentials.
- Generate QR codes.
- Download QR codes as PNG.
- Share visitor passes.
- Configure validity and usage restrictions.
- Revoke credentials.
- View credential usage history.

### Visitor pass

Provide a minimal, mobile-friendly pass containing:

- SchimudtACCESS branding
- QR code
- Visitor name, if configured
- Validity period
- Instructions for presenting the QR code to the camera

Visitor passes must not expose the administration interface or require access to the internal network merely to display an already-issued QR code.

### Audit log

Record:

- Timestamp
- Credential identifier
- Access point
- Authorisation result
- Denial reason
- Gate command result
- Physical gate confirmation, if available

Never log raw credential tokens.

## 9. Security requirements

Treat SchimudtACCESS as a physical security system rather than a convenience automation.

- Keep the administration interface LAN/VPN-only by default.
- Integrate with the existing identity provider where practical.
- Use least-privilege Home Assistant access.
- Protect configuration secrets.
- Rate-limit repeated invalid credential attempts.
- Prevent replay of exhausted credentials.
- Protect administrative endpoints against unauthorised access and CSRF.
- Do not expose sensitive information through health endpoints.
- Run the container as a non-root user.
- Implement configurable audit log retention.
- Document backup and recovery procedures.
- Preserve existing alternative methods of gate access.

Explicitly document that static QR credentials are bearer credentials and can be photographed, copied or shared.

## 10. Performance targets

Initial targets on the existing x86 infrastructure:

| Metric | Target |
|---|---|
| Scanner sampling rate | 3 FPS |
| Recognition latency | Under 1 second under good optical conditions |
| End-to-end gate command latency | Under 2 seconds |
| CPU utilisation | Under 25% of one logical core |
| Memory utilisation | Under 256 MB |
| GPU requirement | None |
| Continuous operation | 24/7 |
| Stream recovery | Within 15 seconds after restoration |

Benchmark against actual hardware and camera streams. Report measured results rather than assuming these targets have been achieved.

## 11. Implementation phases

### Phase 0: Discovery and feasibility

- Inspect existing go2rtc configuration.
- Identify the appropriate camera streams.
- Inspect existing Home Assistant gate controls.
- Identify available hardware decoding capabilities.
- Inspect existing identity provider and deployment conventions.
- Test QR recognition using the actual camera.
- Measure baseline CPU and memory consumption.

Do not proceed to full development until optical feasibility is established.

### Phase 1: Scanner MVP

- Implement RTSP ingestion.
- Implement QR detection.
- Implement reconnect handling.
- Implement duplicate suppression.
- Provide a dry-run mode.
- Measure recognition reliability and resource consumption.

### Phase 2: Credential engine

- Implement database schema and migrations.
- Implement credential creation and validation.
- Implement expiry, revocation and usage limits.
- Implement atomic redemption.
- Implement audit logging.

### Phase 3: Home Assistant integration

- Implement gate control adapter.
- Implement state and safety checks.
- Implement MQTT events and health entities.
- Test using a mock gate controller before enabling physical actuation.

### Phase 4: Administration interface

- Implement dashboard.
- Implement credential management.
- Implement visitor pass generation.
- Implement audit log interface.
- Integrate authentication.

### Phase 5: Production hardening

- Conduct security review.
- Conduct failure-injection testing.
- Benchmark HD and SD streams.
- Conduct a minimum 24-hour soak test.
- Document deployment, operation and recovery.
- Obtain explicit approval before enabling physical gate actuation.

## 12. Definition of Done

The system is complete when:

- Valid QR codes reliably request gate opening.
- Invalid, expired and revoked credentials are rejected.
- Single-use credentials cannot be redeemed twice, including concurrently.
- Holding a QR code in front of the camera does not repeatedly actuate the gate.
- Unrelated QR codes have no effect.
- Camera disconnection does not crash the service.
- Stream ingestion automatically recovers.
- Home Assistant unavailability does not result in delayed or queued gate opening.
- Existing gate safety mechanisms remain intact.
- Administrators can create and revoke credentials without restarting the service.
- Visitor passes can be generated and shared.
- Raw credential tokens are absent from logs and MQTT messages.
- Resource consumption has been measured and documented.
- Automated tests cover credential validation, concurrency and failure scenarios.
- Docker Compose deployment is reproducible.
- Backup and restoration procedures have been tested.
- A 24-hour soak test has been completed.
- Physical actuation has been explicitly approved and tested.

## 13. Deliverables

- Source code
- Dockerfile
- Docker Compose configuration
- Example environment configuration
- Database migrations
- Automated test suite
- Architecture documentation
- API documentation
- Home Assistant integration documentation
- Security and threat model
- Performance benchmark report
- Deployment and recovery runbook

## 14. Engineering constraints

- Follow existing Schimudt infrastructure and branding conventions.
- Consult existing infrastructure documentation before introducing dependencies.
- Reuse existing services where appropriate.
- Do not modify existing go2rtc, Home Assistant, identity provider or network configurations without approval.
- Do not invent infrastructure details, entity IDs or credentials.
- Do not expose services publicly.
- Do not actuate the physical gate during development without explicit approval.
- Report blockers and architectural decisions.
- Prefer maintainability, reliability and simplicity over feature count.