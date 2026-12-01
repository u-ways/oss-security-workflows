## ADDED Requirements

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
