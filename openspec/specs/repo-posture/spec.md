# repo-posture Specification

## Purpose

Reports a public repository's security posture with the OpenSSF Scorecard checks, so maintainers
see weak practices such as unpinned dependencies or missing branch protection.

## Requirements

### Requirement: Scorecard is opt-in and public-only
When `scorecard` is `true` (default `false`) and the repository is public, the `scorecard` job SHALL run the Scorecard CLI against the repository's default branch. The tool name SHALL be `scorecard`. On a private or internal repository the job SHALL be skipped with the reason `runs only on public repositories`. The job SHALL declare only `actions: read`, `contents: read` and `pull-requests: write`, and SHALL produce no SARIF in this version.

#### Scenario: Checks below the top score
- **WHEN** the unit tests normalise the stored Scorecard output of a public repository
- **THEN** the normalised document lists one entry per check that scored below 10 and none for checks that scored 10

#### Scenario: Weekly self-scan
- **WHEN** `scheduled-security.yml` is dispatched manually on this repository
- **THEN** the run has a `scorecard.scan.json` artifact and `Security / Result` passes

#### Scenario: Private repository
- **WHEN** the plan unit tests run with `scorecard: true` and a stubbed `gh` reporting the visibility `private`
- **THEN** the plan marks `scorecard` not to run with the reason "runs only on public repositories", which `Result` shows

### Requirement: Scorecard uses an optional token
The job SHALL authenticate with `SCORECARD_TOKEN` when set and with the job token otherwise. A check that Scorecard could not score with the token it had (score -1) SHALL be reported as inconclusive and SHALL NOT fail the job by itself.

#### Scenario: Token selection
- **WHEN** the unit tests run the Scorecard action script with a stubbed `scorecard` that records its environment, once with `SCORECARD_TOKEN` set and once without
- **THEN** the stub sees `GITHUB_AUTH_TOKEN` equal to `SCORECARD_TOKEN` in the first run and to the job token in the second

#### Scenario: Inconclusive check
- **WHEN** the unit tests normalise a stored Scorecard output in which Branch-Protection scores -1
- **THEN** that finding is `UNKNOWN`, its title marks it inconclusive, and neither the default gate nor `scorecard-fail-on: LOW` is breached

### Requirement: Scorecard results use the shared severity scale
A check scoring below 10 SHALL be a finding whose severity is the check's documented risk level (Critical, High, Medium or Low). A check scoring -1 SHALL be an `UNKNOWN` finding marked inconclusive, so that no gate counts it. Findings SHALL be gated by `scorecard-fail-on` (default empty, report only) and excluded by `scorecard-exclusions`, whose IDs are check names.

#### Scenario: Dangerous workflow
- **WHEN** the unit tests normalise a stored output in which `Dangerous-Workflow` scores 0
- **THEN** the normalised finding is `CRITICAL` and the default gate does not breach

#### Scenario: Gate on request
- **WHEN** the unit tests run enforce-gates on a Scorecard document gated by `scorecard-fail-on: HIGH` in which `Token-Permissions` scores 0
- **THEN** it fails with an error naming scorecard and `scorecard-fail-on`

### Requirement: Scorecard is proven at unit level and by the scheduled run
Scorecard SHALL be covered by unit tests against stored outputs and by the weekly scheduled self-scan, not by an e2e call on every pull request, because each run re-scores this repository against the GitHub API. `docs/E2E_TESTS.md` SHALL say so.

#### Scenario: Stored outputs cover each mapping
- **WHEN** the unit tests run
- **THEN** stored outputs cover a CRITICAL, a HIGH, a MEDIUM and a LOW check, a check at 10 and a check at -1

### Requirement: Scorecard results are not published to the OpenSSF API
The job SHALL NOT publish results to the OpenSSF Scorecard API and SHALL NOT request `id-token: write`.

#### Scenario: Static check
- **WHEN** the unit tests parse `security.yml`
- **THEN** they fail if the `scorecard` job requests `id-token` or `security-events`
