# ADR 000: Provide one reusable security workflow for every repository

| Status | Date | Deciders |
|---|---|---|
| Accepted | 2026-12-01 | u-ways |

## Problem Statement

Every repository in this platform (`fastapi-app-template`, the apps it
generates, `oss-platform`) needs the same security gate in CI. Wiring scanners
by hand in each repository means different versions, different reports and no
single check that proves a scan ran. A ruleset can only require checks by name,
so the gate must surface as one stable check.

## Decision

Ship one reusable workflow, `.github/workflows/security.yml`, triggered only by
`workflow_call`. A caller adds one job, pins one commit SHA, grants four
permissions and gets every default scan: SCA and licences (syft, grype, grant),
SAST (Opengrep), secrets (gitleaks), IaC (checkov, hadolint), workflow lint
(zizmor, actionlint), container images (syft, grype), dependency review and,
on request, OpenSSF Scorecard. A final `Result` job is the only check a ruleset
needs to require (`<caller job name> / Result`).

The workflow is the public interface. Its inputs, secrets, outputs and report
artifact names are a contract from `v1.0.0`; the composite actions behind it
are internal and are not versioned one by one.

## Reasons

| Alternative | Why not chosen |
|---|---|
| A template file each repository copies | Copies drift; fixes and pin updates need a pull request per repository. |
| Several reusable workflows, one per scan | Callers would pin and require several checks and repeat the inputs. |
| Publish each composite action as a public action | Callers would pin many refs; versioning one by one is overhead for one maintainer. |
| A hosted scanning service | Needs accounts and keys, and is not open source. |

## Consequences

- Callers pin `security.yml@<sha> # vX.Y.Z` and receive every fix by moving one
  pin; Renovate can do it for them.
- One `Result` check fits strict rulesets and merge queues.
- Interface changes are breaking for every caller at once, so inputs only grow
  in minor releases and a major release is needed to remove one.
- This repository must prove the workflow end to end on planted fixtures,
  because a bug reaches every caller.

## Related documents

- `README.md`: quick start, permissions and the inputs reference.
- ADR 001: how the workflow runs actions from its own commit.
- ADR 003: one required `Result` check.
