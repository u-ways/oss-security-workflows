# security-workflow Specification

## Purpose

Gives any GitHub repository a complete open-source security scan from one reusable workflow call,
with validated inputs, least-privilege jobs and a single `Result` check that rulesets can require.

## Requirements

### Requirement: One reusable workflow is the public interface
The repository SHALL provide `.github/workflows/security.yml` with `on: workflow_call` as its only trigger and `name: "Security"`. Every input, secret and output SHALL be declared with a full-sentence description. Input and output names SHALL be kebab-case and secret names UPPER_SNAKE_CASE. Callers SHALL need to pin only this workflow.

#### Scenario: Static check of the interface
- **WHEN** the unit tests parse `.github/workflows/security.yml`
- **THEN** they fail if a trigger other than `workflow_call` exists, or if any input, secret or output lacks a description or breaks the naming rule

### Requirement: Every secret is optional and mapped explicitly
The workflow SHALL declare the secrets `REGISTRY_USERNAME`, `REGISTRY_PASSWORD` and `SCORECARD_TOKEN`, each with `required: false`. The documentation SHALL tell callers to map secrets one by one and not to use `secrets: inherit`. A secret SHALL be passed only to the step that uses it, through step-level `env`.

#### Scenario: Call without secrets
- **WHEN** a caller invokes `security.yml` with no `secrets:` block and no image
- **THEN** the run starts and every default scan runs

#### Scenario: Secret reaches only its step
- **WHEN** the unit tests parse `security.yml` and the composite actions
- **THEN** they fail if `REGISTRY_PASSWORD` or `SCORECARD_TOKEN` appears in a job-level or workflow-level `env` block

### Requirement: Inputs are validated before any scan starts
A `Plan` job SHALL validate every input before any scan job starts. On the first run it SHALL report every invalid input, each as an `::error` annotation that names the input, the value's problem and the accepted form, and then fail. When `Plan` fails, no scan job SHALL run.

#### Scenario: Invalid gate value
- **WHEN** a caller sets `sca-fail-on: SEVERE`
- **THEN** the `Plan` job fails with an error naming `sca-fail-on` and listing `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` and the empty value
- **AND** no scan job runs and `Result` fails

#### Scenario: Several invalid inputs are reported together
- **WHEN** a caller sets `working-directory: ../other` and `sast-exclusions: rule-x,2026-13-01`
- **THEN** the `Plan` job reports both errors in the same run before failing

### Requirement: Path inputs are confined to the repository
`working-directory`, every `exclude-paths` entry, every `sast-rules` entry, `licences-policy` and `workflow-lint-root` SHALL be relative paths without `..` segments, a leading `/`, glob characters or whitespace, matching `^[A-Za-z0-9._/@+-]+$`. Every path input SHALL be relative to the repository root, never to `working-directory`, and the README SHALL say so. `working-directory` and `workflow-lint-root` SHALL default to `.` and SHALL be independent of each other.

#### Scenario: Path escaping the repository
- **WHEN** a caller sets `working-directory: services/../../etc`
- **THEN** the `Plan` job fails with an error naming `working-directory`

#### Scenario: Paths are not relative to the working directory
- **WHEN** a caller sets `working-directory: services/api` and `exclude-paths: services/api/tests`
- **THEN** the plan's normalised `exclude-paths` output holds `services/api/tests`, and a finding at `services/api/tests/x.py` is excluded by path

### Requirement: The plan decides which scans run and why
The `Plan` job SHALL output, for each scan job, whether it runs and, if not, the reason. Each skip reason SHALL be a fixed sentence documented in `docs/REPORTING.md`, and `Result` SHALL show it word for word. Later changes MAY add reasons in the same way.

#### Scenario: Reasons are documented
- **WHEN** the unit tests collect every reason string that `plan-scans.sh` can output
- **THEN** each appears word for word in `docs/REPORTING.md`

#### Scenario: Turned-off scan
- **WHEN** a caller sets `sast: false`
- **THEN** the `sast` job is skipped and `Result` shows "turned off (sast: false)" for SAST

#### Scenario: Container scan without an image
- **WHEN** neither `image` nor `image-artifact` is set
- **THEN** the `container-scan` job is skipped and `Result` shows "not requested (no image or image-artifact)"

### Requirement: The default scans use five skip reasons
The skip reasons for the default scans SHALL be `turned off (<input>: false)`, `skipped in the merge queue: the pull request was already scanned (set scan-in-merge-queue to scan here)`, `runs only on pull_request events`, `not requested (no image or image-artifact)` and `runs only on public repositories`.

#### Scenario: Each reason is produced
- **WHEN** the plan unit tests run with a turned-off scan, a `merge_group` event, a `push` event, no image and a stubbed `private` visibility
- **THEN** each of the five reasons appears for the job it applies to

### Requirement: Scans skip in the merge queue unless asked
On `merge_group` events every scan job SHALL be skipped unless `scan-in-merge-queue` is `true`; `Plan` and `Result` SHALL still run and `Result` SHALL pass when nothing failed. The default for `scan-in-merge-queue` SHALL be `false`.

#### Scenario: Merge queue default
- **WHEN** the event is `merge_group` and `scan-in-merge-queue` is unset
- **THEN** every scan job is skipped, `Result` explains that the pull request was already scanned, and `Result` passes

#### Scenario: Merge queue scan on request
- **WHEN** the event is `merge_group` and `scan-in-merge-queue: true`
- **THEN** the enabled scan jobs run

### Requirement: Result is the single required check
A job with id `result` and name `Result` SHALL need every other job, run with `if: always()` and `permissions: {}`. It SHALL write a table of each scan with its outcome and detail to the step summary and the log, and SHALL fail when `Plan` did not succeed, when any scan job ended with any result other than `success` or `skipped`, or when `Plan`'s `run` output marked a job to run and that job's result is `skipped`.

#### Scenario: Result needs every job
- **WHEN** the unit tests parse `security.yml`
- **THEN** they fail unless `result.needs` equals the set of all other job IDs

#### Scenario: A scan fails
- **WHEN** the `secrets` job fails its gate
- **THEN** `Result` fails with an `::error title=Security::` annotation naming "Secrets"

#### Scenario: Everything passes or is skipped
- **WHEN** every scan job either succeeds or is skipped by the plan
- **THEN** `Result` succeeds and a ruleset that requires `<caller job name> / Result` is satisfied

#### Scenario: A scan is cancelled
- **WHEN** a scan job is cancelled by its timeout
- **THEN** `Result` fails and names the cancelled scan

#### Scenario: A planned scan is skipped unexpectedly
- **WHEN** `summarise-result` reads a stored `needs` object in which `Plan`'s `run` marks `sast` true and the `sast` result is `skipped`
- **THEN** `Result` fails with an error saying SAST was planned but did not run

### Requirement: Results are exposed as a workflow output
The workflow SHALL output `results`, a JSON object keyed by scan job id, where each value holds `result` (`passed`, `failed` or `skipped`) and `detail`. It SHALL be set by `Result` even when scans fail.

#### Scenario: Reading results downstream
- **WHEN** a caller job with `needs: security` reads `fromJSON(needs.security.outputs.results).sca.result`
- **THEN** it gets `passed`, `failed` or `skipped`

### Requirement: Scan jobs hold only the permissions every caller grants
The `sca`, `sast`, `secrets`, `iac`, `workflow-lint` and `dependency-review` jobs SHALL declare `permissions` containing only `actions: read`, `contents: read`, `pull-requests: write` and `security-events: write` (the base set). The `scorecard` job SHALL declare only `actions: read`, `contents: read` and `pull-requests: write`, because it uploads no SARIF. `plan` and `result` SHALL declare `permissions: {}`. Each permission line SHALL carry a comment saying why.

#### Scenario: Caller grants the base set
- **WHEN** the calling job grants exactly `actions: read`, `contents: read`, `pull-requests: write` and `security-events: write`
- **THEN** the run starts without a permissions error and every default scan runs

#### Scenario: Static check of permission blocks
- **WHEN** the unit tests parse `security.yml`
- **THEN** they fail if any job asks for a permission outside its allowed set or a permission line lacks a comment

### Requirement: The container scan inherits the caller's grant
The `container-scan` job SHALL declare no `permissions` block, so that it receives `packages: read` only when the calling job grants it. The workflow SHALL declare no top-level `permissions` block for this reason, and the job SHALL run no repository code.

#### Scenario: No permissions block on the container scan
- **WHEN** the unit tests parse `security.yml`
- **THEN** they fail if the `container-scan` job or the workflow's top level declares a `permissions` block

### Requirement: Actions resolve at the workflow's own commit
Each job SHALL check out `job.workflow_repository` at `job.workflow_sha` into `.oss-security-workflows/` and SHALL run the composite actions from that checkout. A caller that pins `security.yml` by commit SHA SHALL therefore run the actions from exactly that commit. Every checkout step in `security.yml`, including the checkout of the caller's repository, SHALL set `persist-credentials: false`.

#### Scenario: Pinned caller
- **WHEN** a caller pins `security.yml@<sha>`
- **THEN** every composite action used in the run comes from commit `<sha>` of this repository

#### Scenario: Credentials never persist
- **WHEN** the unit tests parse `security.yml`
- **THEN** they fail if any `actions/checkout` step lacks `persist-credentials: false`

#### Scenario: Name clash in the caller repository
- **WHEN** the caller repository tracks a `.oss-security-workflows` path in git
- **THEN** the job fails with an error saying the path is reserved

#### Scenario: Leftover directory on a persistent runner
- **WHEN** an untracked `.oss-security-workflows` directory remains in the workspace from an earlier run
- **THEN** the job removes it, checks out the workflow's commit and continues

### Requirement: Scanner binaries are pinned and verified before use
Every scanner SHALL be installed from the version and SHA-256 digest recorded in `versions.json` (container images from a reference pinned by digest). A download whose digest differs SHALL abort the job before the binary runs, and the job SHALL check that the binary reports the pinned version. Scanner binaries SHALL NOT be restored from the Actions cache.

#### Scenario: Tampered download
- **WHEN** the downloaded grype archive's SHA-256 differs from `versions.json`
- **THEN** the job fails with an error naming grype and both digests, and grype never runs

#### Scenario: Unsupported runner
- **WHEN** a job runs on a runner whose architecture is not x86-64 Linux
- **THEN** the job fails with an error saying only Linux x86-64 runners are supported in v1

### Requirement: Runner and timeout are configurable
`runs-on` SHALL accept a runner label or a JSON array of labels and default to `ubuntu-26.04`. Every job SHALL take its runner from the same expression, which passes a value starting with `[` through `fromJSON`. `Plan` SHALL NOT validate `runs-on`, because it runs on the same expression; the README SHALL say that a malformed JSON value fails at job set-up. `timeout-minutes` SHALL default to `20` and apply to every scan job; `Plan` and `Result` SHALL use a fixed 5-minute timeout.

#### Scenario: Self-hosted labels
- **WHEN** the unit tests parse `security.yml`
- **THEN** they fail unless every job's `runs-on` is `${{ startsWith(inputs.runs-on, '[') && fromJSON(inputs.runs-on) || inputs.runs-on }}`

#### Scenario: Timeouts
- **WHEN** the unit tests parse `security.yml`
- **THEN** they fail unless every scan job's `timeout-minutes` is `${{ inputs.timeout-minutes }}` and `plan` and `result` use `5`
