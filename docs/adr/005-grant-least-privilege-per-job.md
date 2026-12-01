# ADR 005: Grant least privilege per job

| Status | Date | Deciders |
|---|---|---|
| Accepted | 2026-12-01 | u-ways |

## Problem Statement

Scanners read untrusted repository content while the job token is in reach.
A reusable workflow cannot raise permissions above what the caller grants, and
GitHub fails the whole run at start-up when any job, even a skipped one, asks
for more than the caller granted.

## Decision

- Callers grant four permissions: `actions: read`, `contents: read`,
  `pull-requests: write` and `security-events: write` (the base set).
- `plan` and `result` declare `permissions: {}`.
- The `sca`, `sast`, `secrets`, `iac`, `workflow-lint` and `dependency-review`
  jobs declare exactly the base set, each line with a comment saying why.
- `scorecard` declares `actions: read`, `contents: read` and
  `pull-requests: write`: it uploads no SARIF in v1 and never requests
  `id-token: write`.
- `container-scan` declares no `permissions` block, so it inherits the caller's
  grant and receives `packages: read` only when the caller grants it for a
  private `ghcr.io` image. The workflow has no top-level `permissions` block for
  the same reason. It runs no repository code. zizmor's
  `excessive-permissions` finding on that job is ignored inline with this
  reason.
- Every checkout sets `persist-credentials: false`, and secrets reach only the
  step that uses them, through step `env`.

## Reasons

| Alternative | Why not chosen |
|---|---|
| A top-level permissions block for every job | The container scan could then never receive `packages: read`. |
| Ask callers for `packages: read` always | Most callers scan no private image; a permission they do not need. |
| One permission set for all jobs | `Plan` and `Result` need nothing; Scorecard needs no SARIF upload. |

## Consequences

- A static test fails when any job asks for a permission outside its set or a
  permission line has no comment.
- A caller who forgets a permission gets a clear start-up error from GitHub.

## Related documents

- `README.md`: the permissions table.
- `tests/unit/static-workflows.bats`.
