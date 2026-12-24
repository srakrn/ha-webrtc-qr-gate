# 0021 — Admin tests for Home Assistant connection and saved actions

Date: 2026-12-24
Status: Accepted

## Context

A scan can be authorised and resolve an enabled action set while the deployment
still lacks Home Assistant URL or token settings, leaving the dispatch rejected
without ever contacting Home Assistant. Operators need a way to verify the
deployed connection and the saved automation trigger without presenting a
credential or waiting for a scan. A manual trigger can still physically open or
close access, so the test path must be explicit, admin-only and clearly
distinguished from normal scan dispatch.

## Decision

- Add a **Home Assistant connection** panel on the admin **Actions** page. Its
  button posts with CSRF protection and performs the same authenticated
  read-only `GET <ha_url>/api/` request using the deployment's URL, token, TLS
  verification and timeout settings. Results report accepted, rejected,
  ambiguous/transport failure, or not configured with a safe detail message;
  tokens are never displayed or logged. The result updates the runtime Home
  Assistant connectivity status.
- Add a **Test saved action** button on each saved action set's detail page. It
  posts with CSRF protection and invokes the saved automations once each in
  order through the existing `HttpAutomationClient`, stopping after the first
  non-accepted outcome and marking later actions skipped, with no retry. The
  UI displays each attempt and warns that the test can immediately affect
  physical access.
- Manual tests do not redeem credentials, claim cooldowns, consume the
  failure-action budget, or write `audit_events`, `action_dispatches` or
  `action_attempts`. They do not publish structured access events. They remain
  available for disabled sets and dry-run mode because they are explicit admin
  operations rather than scan-triggered dispatch.
- Store failures and unknown action sets fail closed with normal 4xx/5xx
  responses. No automated scan or failure path can reach these test controls.

## Consequences

Operators can diagnose missing Home Assistant deployment settings and verify
the configured automation is accepted without issuing or scanning a
credential. A manual test is an intentional physical side-effect path and is
not part of the credential audit trail; physical actuation approval and normal
dispatch cooldowns still apply to scans.
