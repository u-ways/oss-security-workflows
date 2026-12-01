# ADR 004: Gate on normalised findings with time-boxed exclusions

| Status | Date | Deciders |
|---|---|---|
| Accepted | 2026-12-01 | u-ways |

## Problem Statement

Twelve tools report in twelve formats with different severity scales. Callers
need one way to read results, one gate grammar, and a way to accept a known
finding for a while without silencing it forever.

## Decision

- Every tool's native report is normalised into one findings document
  (`oss-security-workflows/findings/v1`) with `CRITICAL`, `HIGH`, `MEDIUM`,
  `LOW` or `UNKNOWN` severities. Gates, exclusions, SARIF, the step summary and
  the sticky comment are all derived from it, by shared code in
  `.github/actions/lib/`.
- Each scan has `<scan>-fail-on` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or empty
  for report only; `|fixed` where findings carry fix data) and
  `<scan>-exclusions` (`ID,YYYY-MM-DD[,reason]`). An exclusion is active while
  today (UTC) is before its date, lasts at most 366 days, and matches a finding's
  `id` or an alias. Excluded findings stay in every report, marked excluded.
- Malformed gates or exclusions fail `Plan` before any scan runs.
- The document records whether the default gate would be breached, so a
  report-only caller still sees what the default would block.

Evidence (spike S3, run
[46565611592](https://github.com/u-ways/oss-security-workflows/actions/runs/46565611592)):

- Code Scanning ignores SARIF `suppressions`: a result with an `external`,
  `accepted` suppression became an open alert like the others. Excluded and
  inline-suppressed results are therefore dropped from the SARIF that is
  uploaded, and kept, with their `suppressions`, in the SARIF artifact.
- `actions/upload-artifact` v7 with `archive: false` and `overwrite: false`
  accepted the same name from two jobs and from a re-run; the run then held two
  artifacts with one name and a pattern download kept one. Each name is
  registered per job, and after every upload the job lists the run's artifacts
  with that name: another one created during this attempt is a duplicate and
  fails the job; one from an earlier attempt only warns.

## Reasons

| Alternative | Why not chosen |
|---|---|
| Each tool's own exit code and flags | Different scales and semantics per tool; no common report or exclusion format. |
| Tool-native ignore files only (`.semgrepignore`, `.gitleaksignore`, checkov skips) | Still honoured, but they never expire and are invisible in reports. |
| Open-ended exclusions | Exceptions are never revisited; 366 days forces a yearly review. |
| Code Scanning as the only report | Optional on private repositories, and it ignores suppressions. |

## Consequences

- Adding a scanner means a runner and a normaliser, not a new reporting stack.
- Golden files pin every normaliser's output.
- `UNKNOWN` never fails a gate; callers see those findings in the reports.

## Related documents

- `docs/REPORTING.md`: the schema, artifact names, gates and exclusions.
- `.github/actions/lib/gate.jq`, `.github/actions/lib/exclusions.sh`.
