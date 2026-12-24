# 0016 — Configure the failure-action budget in the web interface

Date: 2026-12-24
Status: Accepted
Supersedes: the configuration source in ADR 0015

## Context

ADR 0015 introduced a persistent global failure-action invocation budget but
made its limit and window deployment-time environment settings. Operators
need to tune operational thresholds when failure patterns change without
editing deployment configuration or restarting the service. The action sets
and failure bindings are already managed in the admin UI and stored in SQLite.

## Decision

Store the singleton failure-action budget policy in SQLite and edit it in a
**Failure-action budget** form under **Actions** in the authenticated admin UI.
The form requires CSRF protection and validates 1–10,000 automation invocations
per window and a window from >0 to 86,400 seconds. Defaults remain 10
invocations per 60 seconds. Remove the corresponding environment settings so
there is one effective source of truth.

Policy changes apply to the next failure attempt and do not reset the current
budget window. The existing persistent budget, atomic full-cost reservation,
throttled audit/result behaviour and fail-closed handling remain unchanged.
Reads or writes of the policy that fail suppress failure actions.

## Consequences

Operators can tune the threshold live through the same interface as failure
bindings. Policy changes are stored in the same backed-up database. A policy
update cannot be used to clear already-consumed budget in the current window;
a smaller limit throttles sooner and a larger limit permits later attempts
until the window resets.
