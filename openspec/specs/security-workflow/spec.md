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

### Requirement: Optional scanners are off unless the caller turns them on
`security.yml` SHALL accept the boolean inputs `osv-scanner`, `codeql`, `trufflehog`, `zap` and `attest-sbom`, each defaulting to `false`. A caller that sets none of them SHALL get the same pass or fail outcome as before this change, and no optional scanner SHALL download, start or contact anything.

#### Scenario: Existing caller is unaffected
- **WHEN** a caller invokes `security.yml` without any of the five optional inputs
- **THEN** the jobs `osv-scanner`, `codeql`, `trufflehog`, `zap` and `attest-sbom` are skipped
- **AND** `Result` shows each of them as "turned off (<input>: false)"
- **AND** `Result` passes when the default scans pass

#### Scenario: Turning one scanner on runs only that scanner
- **WHEN** a caller sets `osv-scanner: true` and leaves the other optional inputs unset
- **THEN** the `osv-scanner` job runs and the other four optional jobs are skipped as turned off

### Requirement: The optional scanners add no secret
The optional scanners SHALL need no workflow secret beyond those the base workflow declares. The ZAP scan SHALL send no credentials to the container under test.

#### Scenario: Secrets block unchanged
- **WHEN** the unit tests parse `security.yml`
- **THEN** its declared secrets are exactly `REGISTRY_USERNAME`, `REGISTRY_PASSWORD` and `SCORECARD_TOKEN`

### Requirement: The plan validates optional scanner inputs
The `Plan` job SHALL validate every optional scanner input in the same run as the default inputs and fail naming each invalid input. Turning a scanner on without what it needs SHALL be a validation error, not a skip: `zap` without `image` or `image-artifact`, and `attest-sbom` without an `image` that carries a `sha256:` digest, or with `image-artifact`.

#### Scenario: ZAP without an image
- **WHEN** `zap: true` and both `image` and `image-artifact` are empty
- **THEN** `Plan` fails with an error naming `zap`, `image` and `image-artifact`, and no scan job runs

#### Scenario: Invalid optional gate value
- **WHEN** `codeql-fail-on: SEVERE`
- **THEN** `Plan` fails with an error naming `codeql-fail-on` and listing the accepted values

#### Scenario: Attestation of an image archive
- **WHEN** `attest-sbom: true` and only `image-artifact` is set
- **THEN** `Plan` fails with an error saying an attestation needs a registry `image` with a digest

#### Scenario: Attestation of a tag
- **WHEN** `attest-sbom: true` and `image` is `ghcr.io/u-ways/example:1.2.0` without a digest
- **THEN** `Plan` fails with an error naming `attest-sbom` and `image` and asking for `image@sha256:<digest>`

### Requirement: The ZAP time cap fits the job timeout
`Plan` SHALL fail when `zap-max-minutes` plus 10, plus any `zap-ready-timeout-seconds` above 90 rounded up to whole minutes, is greater than `timeout-minutes`, with an error naming the inputs, so the active scan cap always leaves time for start-up, the readiness wait, passive scanning and reports inside the job timeout.

#### Scenario: Cap too close to the timeout
- **WHEN** `zap: true`, `zap-max-minutes: 15` and `timeout-minutes` is unset (20)
- **THEN** `Plan` fails with an error naming `zap-max-minutes` and `timeout-minutes`

#### Scenario: Defaults fit
- **WHEN** `zap: true` and neither input is set
- **THEN** `Plan` accepts the pair (10 plus 10 equals 20)

#### Scenario: Long readiness timeout
- **WHEN** `zap: true`, `zap-ready-timeout-seconds: 600` and the other inputs are unset
- **THEN** `Plan` fails with an error naming `zap-max-minutes`, `zap-ready-timeout-seconds` and `timeout-minutes` (10 plus 10 plus 9 is more than 20)

### Requirement: The plan decides when optional scanners run
`Plan` SHALL output a run decision and reason for each optional job. `osv-scanner`, `codeql`, `trufflehog` and `zap` SHALL follow the default scans' merge-queue rule. `codeql` SHALL skip with `runs only on public repositories` on a non-public repository.

#### Scenario: Merge queue skips an optional scan
- **WHEN** `trufflehog: true` and the event is `merge_group` with `scan-in-merge-queue` unset
- **THEN** the `trufflehog` job is skipped and `Result` shows the merge-queue reason

#### Scenario: CodeQL on a private repository
- **WHEN** `codeql: true` and the repository is private
- **THEN** the `codeql` job is skipped and `Result` shows "runs only on public repositories"

### Requirement: Attestation never runs for pull requests or the merge queue
`attest-sbom` signs rather than scans, so the default merge-queue rule does not apply to it. It SHALL skip on every event whose name starts with `pull_request` and on `merge_group`, whatever `scan-in-merge-queue` says, with the new reason `runs only outside pull requests and the merge queue`, which `docs/REPORTING.md` SHALL list word for word.

#### Scenario: Attestation on a pull request
- **WHEN** `attest-sbom: true`, `image` carries a digest and the event is `pull_request`
- **THEN** the `attest-sbom` job is skipped and `Result` shows "runs only outside pull requests and the merge queue"

#### Scenario: Attestation in the merge queue on request
- **WHEN** `attest-sbom: true`, `scan-in-merge-queue: true` and the event is `merge_group`
- **THEN** the `attest-sbom` job is still skipped with "runs only outside pull requests and the merge queue"

#### Scenario: Attestation on push
- **WHEN** `attest-sbom: true`, `image` names a registry image by digest and the event is `push`
- **THEN** the `attest-sbom` job runs after `container-scan`

#### Scenario: Attestation on a pull request review
- **WHEN** `attest-sbom: true`, `image` carries a digest and the event is `pull_request_review`
- **THEN** the `attest-sbom` job is skipped and `Result` shows "runs only outside pull requests and the merge queue"

### Requirement: Attestation runs only on maintainer events
`attest-sbom` SHALL run only on `push`, `release`, `schedule` and `workflow_dispatch` events. On any other event that is not a pull request or merge queue event, such as `workflow_run` or `issue_comment`, which unreviewed changes can trigger, it SHALL skip with the new reason `runs only on push, release, schedule and workflow_dispatch events`, which `docs/REPORTING.md` SHALL list word for word.

#### Scenario: Attestation on workflow_run
- **WHEN** `attest-sbom: true`, `image` carries a digest and the event is `workflow_run`
- **THEN** the `attest-sbom` job is skipped and `Result` shows "runs only on push, release, schedule and workflow_dispatch events"

#### Scenario: Attestation on release
- **WHEN** `attest-sbom: true`, `image` carries a digest and the event is `release`
- **THEN** the `attest-sbom` job runs after `container-scan`

### Requirement: Optional scan jobs fit the permissions every caller grants
The `osv-scanner`, `codeql` and `trufflehog` jobs SHALL declare `permissions` containing only `actions: read`, `contents: read`, `pull-requests: write` and `security-events: write`, each line commented. The `zap` and `attest-sbom` jobs SHALL declare no `permissions` block and inherit the caller's grant, because they need `packages: read` or `id-token: write` that only some callers give.

#### Scenario: Caller granting only the base permissions
- **WHEN** the calling job grants exactly the four base permissions and sets `osv-scanner`, `codeql` and `trufflehog` to `true` on a public, MIT-licensed repository
- **THEN** the run starts without a permissions error and all three jobs run

#### Scenario: Static check pins the permission blocks
- **WHEN** the unit tests parse `.github/workflows/security.yml`
- **THEN** they fail if `osv-scanner`, `codeql` or `trufflehog` asks for any other permission, or if `zap` or `attest-sbom` gains a `permissions` block

### Requirement: Inherited OIDC power is documented
The README Permissions section and `docs/OPTIONAL_SCANNERS.md` SHALL state that every job without a `permissions` block, including `container-scan` and `zap`, inherits `id-token: write` when the calling job grants it, and SHALL recommend making attestation a separate call that turns every other scan off. They SHALL say that `container-scan` still runs in that call, to produce the SBOM, and holds the grant while it reads the image.

#### Scenario: Documentation check
- **WHEN** the unit tests read the README Permissions section
- **THEN** it has rows for `packages: read`, `id-token: write` and `attestations: write`, and the `id-token: write` row names `container-scan` and `zap` as inheriting it

### Requirement: Result accounts for every optional job
`Result` SHALL need all five optional jobs. It SHALL show each one with its outcome and detail, include them in the `results` output, and fail when any of them ends with a result other than `success` or `skipped`, or was planned to run and was skipped.

#### Scenario: Optional scanner failure fails Result
- **WHEN** `codeql: true` and the `codeql` job breaches its gate
- **THEN** `Result` fails with an error annotation naming "CodeQL"
- **AND** `fromJSON(needs.security.outputs.results).codeql.result` is `failed`

#### Scenario: Optional scanner success is shown
- **WHEN** `zap: true` and the `zap` job succeeds
- **THEN** the `Result` table shows "ZAP API scan" as passed

### Requirement: The attestation row shows what was signed or where it failed
The `attest-sbom` job SHALL output a `detail` that `Result` shows for "SBOM attestation". On success it SHALL hold the subject with its digest and the attestation URL. On failure it SHALL name the stage that failed: preflight, SBOM check or signing.

#### Scenario: Attestation succeeded
- **WHEN** `summarise-result` reads a stored `needs` object in which `attest-sbom` succeeded with detail `ghcr.io/u-ways/example@sha256:<digest>` and an attestation URL
- **THEN** the "SBOM attestation" row shows passed, the subject with its digest and the URL

#### Scenario: Attestation refused at signing
- **WHEN** `summarise-result` reads a stored `needs` object in which `attest-sbom` failed with detail `signing failed`
- **THEN** `Result` fails and the "SBOM attestation" row says signing failed

### Requirement: Attestation results are workflow outputs
`security.yml` SHALL expose the outputs `sbom-attestation-id` and `sbom-attestation-url`. They SHALL hold the values from the attestation step when an attestation was made, and be empty otherwise.

#### Scenario: Outputs after an attestation
- **WHEN** the `attest-sbom` job makes an attestation
- **THEN** `sbom-attestation-url` is the URL that `actions/attest` returned and `sbom-attestation-id` is the matching ID

#### Scenario: Outputs without an attestation
- **WHEN** `attest-sbom` is `false`
- **THEN** both outputs are empty strings
