# 0022. Deduplicated generic QR notifications

Date: 2026-12-24

## Status

Accepted

## Context

Non-credential QR codes were counted by the scanner and otherwise ignored. An
operator may want a notification when someone presents a generic QR code, while
the safety rules still forbid retaining, publishing or executing decoded QR
content and require that unrelated QR codes cannot affect physical access.
Anyone can display arbitrary generic QR codes, so notifications must also be
deduplicated and rate-bounded.

## Decision

- The detector reduces every non-credential QR code immediately to a
  domain-separated SHA-256 hash (`GenericQrCandidate.content_hash`) and retains
  only a 12-character fingerprint for logs, events and cooldown keys. Decoded
  content is never stored, logged, published or executed.
- The worker suppresses repeated generic QR fingerprints while they remain
  visible using a separate duplicate suppressor with the existing
  `duplicate_suppression_seconds` window, and exposes a generic QR handler to the
  embedded supervisor.
- The admin **Actions** page can bind one enabled action set to the
  `generic_qr` trigger. When bound, deduplicated generic QR detections dispatch
  that action set via the existing at-most-once dispatcher, using the same
  persistent per-fingerprint cooldown and sharing the persistent global
  failure-action budget. Missing or disabled sets fail closed without dispatch.
  Generic QR detections add no credential denial audit row because they are not
  credential attempts.
- The publisher emits a structured, non-retained JSON `GenericQrEvent` on
  `<prefix>/event/generic_qr` when MQTT is configured, containing only the
  fingerprint, timestamp and optional action set/result/attempts. Dry-run mode
  only logs the fingerprint and dispatches/publishes nothing.
- The admin UI and documentation warn that generic QR notification action sets
  must be notification-only and must never be able to open physical access.

## Consequences

- Operators can notify household members when a generic QR code is presented,
  through a configured action set and/or an MQTT automation subscribing to the
  generic QR event.
- A generic QR can invoke the bound automation and consume failure-action
  budget, so the binding is intentionally opt-in, cooldown-protected and
  globally throttled. Low-entropy QR content remains non-reversible in normal
  use but its fingerprint is not treated as a secret.
- The failure-bindings schema gains the `generic_qr` trigger through a new
  forward-only migration; existing failure bindings and audit data are
  preserved.
