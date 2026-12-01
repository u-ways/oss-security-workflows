# ADR 003: Expose one required Result check and skip scans in the merge queue

| Status | Date | Deciders |
|---|---|---|
| Accepted | 2026-12-01 | u-ways |

## Problem Statement

A ruleset requires checks by name. `security.yml` runs up to eight scan jobs,
and which of them run depends on inputs, the event and the repository. A
caller who required each scan by name would have to update the ruleset with
every input change, and a skipped job counts as passed. Scanning again in a
merge queue repeats the pull request's scan and slows every merge.

## Decision

- A final job `result`, named `Result`, needs every other job, runs with
  `if: always()` and `permissions: {}`, and is the only check a ruleset
  requires: `<caller job name> / Result`.
- `Result` fails when `Plan` did not succeed, when any scan job ended other
  than `success` or `skipped`, or when `Plan`'s `run` output planned a job that
  GitHub skipped (for example after an expression error). It writes a table of
  every scan with its outcome and detail, and outputs `results`.
- `Plan` decides which scans run and states a fixed reason for each one it
  skips; `Result` shows the reason word for word.
- On `merge_group` events every scan job skips unless `scan-in-merge-queue` is
  `true`. `Plan` and `Result` still run, so `Result` passes.

## Reasons

| Alternative | Why not chosen |
|---|---|
| Require each scan job by name | Breaks when inputs turn scans on or off; a skipped job satisfies a required check. |
| No aggregate job; rely on the caller job's status | A reusable workflow call has no single check of its own on the pull request. |
| Always scan in the merge queue | The merge commit was already scanned as the pull request; repeated scans cost minutes and queue time. Callers can opt in. |

## Consequences

- One stable check name across every version of the workflow.
- A planned scan that silently disappears fails the check instead of passing.
- Personal repositories have no merge queue; the merge-queue rule is proven by
  unit tests with a synthetic event.

## Related documents

- `.github/actions/plan-scans/`, `.github/actions/summarise-result/`.
- `docs/REPORTING.md`: the skip reasons.
