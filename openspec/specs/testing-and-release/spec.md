# testing-and-release Specification

## Purpose

Proves the workflow works before it ships, keeps every pin current and verifiable, and releases it
so callers can pin an exact commit with a readable version.

## Requirements

### Requirement: Action logic has offline unit tests
All logic in the composite actions SHALL live in scripts and jq filters with bats unit tests that run offline: input validation and planning, exclusions, gates, every normaliser against stored native reports and golden files, SARIF derivation, rendering, artifact naming, comment upserts, tool installation, image resolution and the `Result` summary. `just test-unit` SHALL run them.

#### Scenario: Unit suite in CI
- **WHEN** a pull request changes a normaliser
- **THEN** the CI job "Unit tests" runs `just test-unit` and fails if any golden file differs

#### Scenario: Host environment does not leak
- **WHEN** the unit tests run inside GitHub Actions
- **THEN** each script under test runs with every `GITHUB_*`, `RUNNER_*` and `INPUT_*` variable it reads unset unless the test sets it

### Requirement: Workflow files pass static checks
The unit tests SHALL fail when any workflow or composite action uses a third-party action not pinned to a 40-character commit SHA followed by a `# vX.Y.Z` comment, a job lacks `timeout-minutes`, a `run` script contains `${{`, or documentation shows `secrets: inherit` for `security.yml`.

#### Scenario: Tag-pinned action
- **WHEN** a change adds `uses: actions/checkout@v7` to a workflow
- **THEN** the static checks fail and name the file and line

### Requirement: Failure paths are tested at the action level
CI SHALL run the composite actions directly with planted inputs and `continue-on-error`, then assert the step outcome is `failure`, for: a breached gate, a duplicate artifact name in one job, a tool download whose digest differs from its pin, and an invalid image reference.

#### Scenario: Gate breach
- **WHEN** the action tests run the report and enforce-gates actions on a stored findings document with a High finding and `fail-on: HIGH`
- **THEN** the enforce step's outcome is `failure` and the assertion step passes

#### Scenario: Tampered download
- **WHEN** the action tests run `setup-tools` with `OSW_VERSIONS_FILE` pointing at a copy whose grype digest is wrong
- **THEN** the step outcome is `failure`

### Requirement: Default gates are proven with the real scanners
A CI matrix job named "Gate tests" SHALL, for each of `sca`, `licences`, `sast`, `secrets`, `iac`, `workflow-lint` and `container-scan`, run that scan's real composite actions, report-findings and enforce-gates on its planted fixture with default gates, with `continue-on-error` on the enforce step. It SHALL then assert that the outcome is `failure` and that the enforce step's `errors` output names each expected tool and the scan's `<scan>-fail-on` input.

#### Scenario: Planted fixture breaches its default gate
- **WHEN** the gate tests run on a pull request
- **THEN** every matrix entry passes because its enforce step failed with errors naming the expected tools and input

#### Scenario: A gate that stops failing
- **WHEN** a change makes the IaC default gate pass on `tests/fixtures/iac/planted`
- **THEN** the `iac` gate test fails, saying the enforce step's outcome was `success`

### Requirement: Every default scanner is proven end to end
CI SHALL call `./.github/workflows/security.yml` once per scan on `tests/fixtures/<scan>/planted` with an empty gate and once on `tests/fixtures/<scan>/clean` with default gates, for `sca`, `licences`, `sast`, `secrets`, `iac`, `workflow-lint` and `container-scan`; the `workflow-lint` calls SHALL set `workflow-lint-root` to the fixture directory. An assertion job SHALL check each call's results and reports against `tests/e2e/expectations.json`.

#### Scenario: Planted fixtures are detected
- **WHEN** the e2e calls finish
- **THEN** the assertion job confirms each planted report holds its expected IDs and has `gate.default.breached: true`

#### Scenario: Empty planted report
- **WHEN** a planted report holds no findings, as it would if a scanner silently skipped the fixture
- **THEN** the assertion job fails and names the report

#### Scenario: Clean fixtures pass default gates
- **WHEN** the e2e calls on clean fixtures finish
- **THEN** every clean call's `Result` succeeded

#### Scenario: Registry image path
- **WHEN** CI scans `registry.k8s.io/pause:3.10` by digest
- **THEN** the call succeeds and `image-digest` is a `sha256:` digest

### Requirement: Behaviours verified only offline are listed
Dependency review and Scorecard SHALL be covered at unit level, as their own capabilities state. `docs/E2E_TESTS.md` SHALL list every behaviour that is verified only offline, with stored API answers or stubs, and why: private GHCR pulls, an unavailable dependency graph, unavailable Code Scanning, comment 403s, inconclusive Scorecard checks, merge-queue planning, fork pull request heads on `pull_request_target` and self-hosted labels.

#### Scenario: Offline list is complete
- **WHEN** the documentation tests read `docs/E2E_TESTS.md`
- **THEN** they fail unless its "Verified offline only" section names each of those behaviours

### Requirement: The repository scans itself with default gates
CI SHALL run a job named `Security` that calls `./.github/workflows/security.yml` on this repository with default gates, `exclude-paths: tests/fixtures, tests/samples, tests/sast-rules`, and `upload-sarif: true`. A weekly scheduled workflow SHALL run the same call with `scorecard: true` and `secrets-history: full`.

#### Scenario: Required self-scan
- **WHEN** a pull request is opened
- **THEN** the check `Security / Result` runs and must pass before merging

### Requirement: The workflow repository passes its own lint
This repository's own workflows and composite actions SHALL pass zizmor and actionlint at the default gate, with any deliberate exception documented by an inline ignore comment, or an entry in `.github/zizmor.yml`, that states the reason.

#### Scenario: Self-scan lint
- **WHEN** this repository's CI calls `security.yml` on itself with default gates
- **THEN** the Workflow lint job passes

### Requirement: Every pin lives in versions.json
Every scanner and development tool version with its SHA-256 digest, and every container image reference with its digest, SHALL appear only in `versions.json`. Third-party action pins SHALL appear only in `uses:` lines. `just check-versions` SHALL fail on a version or digest found anywhere else in the actions or scripts.

#### Scenario: Stray version
- **WHEN** a script hard-codes `grype_0.122.1`
- **THEN** `just check-versions` fails and names the file

### Requirement: Pins match their upstream releases
`just verify-versions` SHALL check each digest in `versions.json` against the digest GitHub reports for the release asset, or against a fresh download where GitHub reports none, and CI SHALL run it on every pull request. `just pin-versions` SHALL fill in digests for the versions written in the file.

#### Scenario: Version bump without a digest update
- **WHEN** a pull request raises syft's version in `versions.json` but leaves the old digest
- **THEN** the CI job "Versions" fails and tells the author to run `just pin-versions`

### Requirement: Updates wait for a release to age
A version SHALL be adopted only when its release is at least 7 days old. Renovate SHALL propose updates for every entry in `versions.json` and every pinned action with a 7-day minimum release age, label them `dependencies`, and ignore `tests/fixtures/`. `just verify-versions` SHALL fail for a pinned release younger than 7 days.

#### Scenario: Renovate configuration
- **WHEN** the unit tests read `.github/renovate.json` with jq
- **THEN** they fail unless `minimumReleaseAge` is `"7 days"` globally and in the package rules for the `versions.json` manager and for GitHub Actions, and `ignorePaths` covers `tests/fixtures/**`

#### Scenario: Fresh release
- **WHEN** `just verify-versions` runs against a stubbed release API in which a pinned release was published yesterday
- **THEN** it fails and names the tool and its release date

### Requirement: just is the only command surface
The `justfile` SHALL list its recipes by default, name recipes `[verb]-[noun]`, put `.tools/bin` first on `PATH`, export `OPENSPEC_TELEMETRY=0` and `OPENSPEC_NO_UPDATE_CHECK=1`, and provide `check`, which runs shell lint, workflow lint, unit tests, rule tests, the offline versions check and `openspec validate --all --strict`. CI jobs SHALL call just recipes rather than inline commands.

#### Scenario: Inline commands in CI
- **WHEN** the unit tests parse `.github/workflows/ci.yml`
- **THEN** they fail and name the step if any `run:` does not start with `just `

#### Scenario: OpenSpec runs quietly
- **WHEN** the unit tests read the `justfile`
- **THEN** they fail unless it exports `OPENSPEC_TELEMETRY=0` and `OPENSPEC_NO_UPDATE_CHECK=1`

### Requirement: A machine without just can bootstrap itself
`scripts/install-tools.sh`, which needs only bash, `curl`, `sha256sum`, `tar`, `unzip` and `jq`, SHALL install every `versions.json` tool, `just` included, into `.tools/bin` after verifying each digest, and the `install-tools` recipe SHALL call it.

#### Scenario: Local parity
- **WHEN** a contributor without `just` runs `./scripts/install-tools.sh` and then `.tools/bin/just check` on a Linux x86-64 machine without root
- **THEN** the same checks run as in CI, with tools installed under `.tools/bin` from `versions.json`

### Requirement: Every merge to main drafts a release
On each push to `main`, a workflow SHALL compute the next version: the patch after the highest `v<major>.<minor>.<patch>` tag with `<major>` from `.project-version`, or `v<major>.0.0` when none exists. It SHALL replace any draft for that version with a new draft targeting the pushed commit with generated notes, and SHALL never delete a published release.

#### Scenario: First release
- **WHEN** `.project-version` holds `1`, no `v1.*` tag exists and a commit lands on `main`
- **THEN** a draft release `v1.0.0` exists targeting that commit

#### Scenario: Next patch
- **WHEN** `v1.0.3` is the highest published tag and a commit lands on `main`
- **THEN** the only draft is `v1.0.4`, targeting the new commit

### Requirement: Publishing moves the floating major tag
`just publish-release <tag>` SHALL publish the draft release, then force-move `v<major>` to the release commit with the contributor's own git credentials, so that no stored credential and no undocumented job-token behaviour moves the tag. For a published release it SHALL only move the tag. It SHALL refuse a tag that is not `vX.Y.Z` or whose major differs from `.project-version` there, and when the push is refused it SHALL print GitHub's message and name the missing credential.

#### Scenario: Publish v1.0.4
- **WHEN** the unit tests run `just publish-release v1.0.4` against a temporary repository with a bare remote and a stubbed `gh` holding draft `v1.0.4`
- **THEN** the draft is published and the remote's tag `v1` points at the same commit as `v1.0.4`

#### Scenario: Refused tag push
- **WHEN** the bare remote's hook rejects the push of `v1` with GitHub's workflow-permission message
- **THEN** the recipe fails, prints the message, and says a credential with the `workflow` scope or SSH access is needed

### Requirement: Published releases are checked for the floating tag
A workflow on `release: published`, holding only `contents: read`, SHALL fail with an error naming `just publish-release <tag>` when `v<major>` does not point at the release commit within 10 minutes.

#### Scenario: Release published without moving the tag
- **WHEN** `scripts/check-release-tags.sh v1.0.4` runs against a remote where `v1` still points at `v1.0.3`, with the wait shortened for the test
- **THEN** it fails with an error naming `just publish-release v1.0.4`

### Requirement: Repository rules are kept as code
`.github/rulesets/` SHALL hold the default-branch ruleset (pull request required, squash merges only, linear history, signed commits, zero approvals, required checks `Checks` and `Security / Result` from GitHub Actions, administrators may bypass only through a pull request) and a ruleset that blocks updating or deleting `v*.*.*` tags. `just plan-rulesets` SHALL show differences from the live rules and `just apply-rulesets` SHALL apply them.

#### Scenario: Drift
- **WHEN** the unit tests run `just plan-rulesets` against a stubbed `gh` whose live default-branch ruleset differs from `.github/rulesets/default-branch.json`, as after an edit in the GitHub UI
- **THEN** it prints the difference and exits non-zero

### Requirement: Only administrators move the floating major tag
`.github/rulesets/` SHALL also hold a ruleset over `refs/tags/v*`, excluding `refs/tags/v*.*.*`, that blocks creating, updating and deleting those tags, with the repository administrator role as the only bypass actor, so that no job token or stored credential can point `v1` at other code.

#### Scenario: Floating-tags ruleset
- **WHEN** the unit tests read `.github/rulesets/floating-tags.json`
- **THEN** it targets tags, includes `refs/tags/v*`, excludes `refs/tags/v*.*.*`, has the rules `creation`, `deletion` and `update`, and its only bypass actor is `RepositoryRole` 5 in `always` mode

### Requirement: The diagram export stays current
`just export-diagrams` SHALL export the diagram's PNG with the draw.io desktop CLI and record, beside it, the SHA-256 of the `.drawio` file it was exported from.

#### Scenario: Stale diagram export
- **WHEN** the `.drawio` file changes and `just export-diagrams` is not run
- **THEN** the documentation tests fail, saying the PNG is out of date

### Requirement: Callers are told how to pin and permit
The README SHALL open its quick start with a caller job that pins `security.yml` by full commit SHA with a `# vX.Y.Z` comment, grants the base permissions and maps secrets explicitly. It SHALL document permissions, secrets, default gates, exclusions, merge queues and image scanning. Its Inputs, Secrets and Outputs tables SHALL repeat the descriptions in `security.yml` word for word.

#### Scenario: Description drift
- **WHEN** an input's description in `security.yml` differs from its README row
- **THEN** the unit tests fail and name the input

#### Scenario: Quick start pin
- **WHEN** the unit tests run `just pin-docs` against a stubbed `gh` whose latest published release is `v1.0.0`
- **THEN** the README quick start pins that release's commit SHA with `# v1.0.0` as a comment

### Requirement: Decisions and design are documented
The repository SHALL hold ADRs in `docs/adr/NNN-kebab-title.md` with an index, a draw.io diagram of the job graph and reporting pipeline with an exported PNG beside it, a FAQ, and guides for contributing, releasing, reporting, SAST rules and e2e tests. The FAQ SHALL answer whether a calling repository needs a set-up hook (it does not: v1 reads lockfiles and never runs repository code).

#### Scenario: ADR index
- **WHEN** the unit tests list `docs/adr/`
- **THEN** every ADR file appears in `docs/adr/README.md` and every index row links to an existing file

#### Scenario: No set-up hook
- **WHEN** the documentation tests read `docs/FAQ.md`
- **THEN** they fail unless it has the entry "Does my repository need a set-up hook?"

### Requirement: Every optional scanner has planted and clean fixtures
The repository SHALL hold `tests/fixtures/<scan>/planted` and `tests/fixtures/<scan>/clean` for each of `osv-scanner`, `codeql`, `trufflehog` and `zap`. The planted fixture SHALL breach the scanner's default gate and the clean fixture SHALL pass it. Fixtures SHALL hold no live credential and no installable malicious code: a malicious package SHALL appear only as a lockfile entry.

#### Scenario: Fixture layout check
- **WHEN** `just test-unit` runs
- **THEN** it fails if any of the four scans lacks a `planted` or `clean` fixture directory

### Requirement: Stored samples never match the fixture detector
Stored TruffleHog samples under `tests/samples/trufflehog/` SHALL use fake values that the fixture detector's pattern cannot match, so only the planted fixture file holds a match.

#### Scenario: Sample token format
- **WHEN** `just test-unit` searches `tests/samples/` with the fixture detector's regular expression
- **THEN** it finds no match

### Requirement: Every optional scanner is proven end to end
CI SHALL call `./.github/workflows/security.yml` per optional scanner on its planted fixture with an empty gate, and on its clean fixture with the default gate or a stricter one, using the inputs listed in `tests/e2e/expectations.json`. Every default scan SHALL be off and `container-scan-fail-on` empty in these calls. The assertion job SHALL check each call's job results and downloaded JSON and SARIF reports against those expectations.

#### Scenario: Planted OSV fixture
- **WHEN** the e2e call scans `tests/fixtures/osv-scanner/planted` with `osv-scanner-fail-on: ""`
- **THEN** the assertion job confirms that the report lists `MAL-2025-20690` as `CRITICAL` with a `Malicious package:` title, lists the `jinja2` `2.10` finding as `HIGH`, and has `gate.default.breached: true`

#### Scenario: Planted TruffleHog fixture
- **WHEN** the e2e call scans `working-directory: tests/fixtures/trufflehog/planted` with `secrets-history: full`, `trufflehog-results: verified,unknown`, `trufflehog-fail-on: ""` and the fixture detector config whose verification endpoint is unreachable
- **THEN** the assertion job confirms at least one unknown finding, all with the same `TH-` fingerprint and all under `tests/fixtures/trufflehog/planted/`

#### Scenario: Clean fixtures pass
- **WHEN** the e2e calls on the four clean fixtures finish
- **THEN** every clean call's `Result` succeeded

### Requirement: The planted secret is proven absent from logs and reports
The e2e assertion job SHALL read the planted TruffleHog value from the fixture file at run time and fail if it appears in any downloaded report artifact or in the log of any TruffleHog job of the run, which it fetches through the Actions API with `actions: read`.

#### Scenario: Value absent everywhere
- **WHEN** the TruffleHog e2e calls finish
- **THEN** the assertion job finds the planted value in no `*.scan.e2e-*` artifact and no TruffleHog job log

### Requirement: Default gates of optional scanners are proven with the real scanners
The "Gate tests" matrix job SHALL also have the entries `osv-scanner`, `codeql`, `trufflehog` and `zap`, run as the default scans' entries are: the real actions on the planted fixture with the default gate, then `just assert-gate-failure <scan>`, which SHALL also check that the reports were written. In the `trufflehog` entry, a local verification endpoint answering `200` SHALL make the planted match verified.

#### Scenario: OSV gate breach
- **WHEN** the `osv-scanner` gate test runs the OSV-Scanner action on `tests/fixtures/osv-scanner/planted` with the default gate
- **THEN** the enforce step's outcome is `failure`, its errors name osv-scanner and `osv-scanner-fail-on`, and both `osv-scanner.scan.json` and `osv-scanner.scan.sarif` exist

#### Scenario: Verified TruffleHog secret
- **WHEN** the `trufflehog` gate test starts the local verification endpoint and runs the TruffleHog action with the fixture detector config
- **THEN** the enforce step's outcome is `failure`, the report holds a verified finding, and neither the reports, the step summary nor the PR comment body rendered offline contain the planted value

### Requirement: Attestation is proven outside pull requests
A workflow SHALL call `security.yml` with `attest-sbom: true` for the pinned public e2e registry image digest in `versions.json`, without pushing any image, and verify the attestation with `gh attestation verify`. It SHALL run on `push` to `main` and `workflow_dispatch`. The pull request e2e call SHALL run on `pull_request` events only and assert that `attest-sbom` was skipped; `Checks` SHALL accept skipped jobs.

#### Scenario: Pull request run
- **WHEN** CI runs on a pull request and calls `security.yml` with `attest-sbom: true` and a pinned image digest
- **THEN** the assertion job confirms that `attest-sbom` was skipped and that `sbom-attestation-url` is empty

#### Scenario: Push to main
- **WHEN** CI runs on a push to `main`
- **THEN** the pull request attestation call is skipped and `Checks` passes

#### Scenario: Main branch attestation
- **WHEN** the attestation workflow runs on a push to `main`
- **THEN** `gh attestation verify` succeeds for the pinned digest with the CycloneDX predicate type, and no image was pushed to any registry

### Requirement: Optional scanner logic has offline unit tests
Each optional scanner's validation rules in `Plan`, its normaliser, severity mapping, fingerprinting, history range, redaction, log guard, container start-up arguments, report reduction and plan rendering SHALL have bats unit tests. These SHALL run offline against stored native reports under `tests/samples/<tool>/` with golden files, through `just test-unit`.

#### Scenario: Golden normalisation of optional scanners
- **WHEN** `just test-unit` runs
- **THEN** it normalises the stored OSV-Scanner, CodeQL, TruffleHog and ZAP reports and fails if any result differs from its golden file

### Requirement: Optional scanner pins follow the versions rules
OSV-Scanner, the CodeQL bundle, TruffleHog, the ZAP image and the ZAP fixtures' base image SHALL be pinned only in `versions.json`, covered by `just check-versions`, `just verify-versions` and `just pin-versions`, and updated by Renovate with the 7-day minimum release age. `actions/attest` SHALL be pinned only in its `uses:` line.

#### Scenario: Stray CodeQL version
- **WHEN** a script in `.github/actions/codeql/` hard-codes `2.27.6`
- **THEN** `just check-versions` fails and names the file

#### Scenario: Digest in a fixture Dockerfile
- **WHEN** a Dockerfile under `tests/fixtures/zap/` names an image digest
- **THEN** `just check-versions` fails and names the file

### Requirement: Image pins age from their build date
For a container image pin, `just verify-versions` SHALL measure the 7-day minimum age from the creation date of the image behind the pinned digest, because version tags are rebuilt after their release. The pinned digest SHALL resolve in its registry. A version tag that upstream rebuilt after the pin SHALL be reported as a warning naming the new digest, not as a failure, so an upstream rebuild never blocks pull requests.

#### Scenario: Rebuilt tag
- **WHEN** an image pin's release is a year old but its digest's image was created two days ago
- **THEN** `just verify-versions` fails, naming the image and its creation date

#### Scenario: Tag rebuilt after the pin
- **WHEN** the stubbed registry names a new digest for an image pin's tag and the pinned digest's image is ten days old
- **THEN** `just verify-versions` passes with a warning that names the new digest and says to run `just pin-versions` once the new image is 7 days old

#### Scenario: Pinned digest gone
- **WHEN** the pinned digest no longer resolves in the stubbed registry
- **THEN** `just verify-versions` fails, naming the image and the pinned digest

### Requirement: The self-scan uses the token-free optional scanners
The repository's own `Security` self-scan SHALL also turn on `trufflehog` and `codeql` (for `actions` and `python`). The weekly scheduled scan SHALL also turn on `trufflehog` with full history.

#### Scenario: Self-scan rows
- **WHEN** a pull request is opened on this repository
- **THEN** `Security / Result` shows TruffleHog and CodeQL as passed

### Requirement: Optional scanners are documented where callers look
The README Inputs, Outputs and Permissions tables SHALL list every new input, output and permission, with input and output descriptions identical to `security.yml`. `docs/OPTIONAL_SCANNERS.md` SHALL explain for each scanner what it adds, how to turn it on, its permissions, gate and exclusion IDs, runtime and licence terms. `AGENTS.md`, `docs/E2E_TESTS.md`, `docs/REPORTING.md`, the ADR index and the job-graph diagram SHALL cover the new actions, jobs and workflow.

#### Scenario: Description drift
- **WHEN** a new input's description in `security.yml` differs from its README row
- **THEN** the unit tests fail and name the input

#### Scenario: ADR index
- **WHEN** the unit tests list `docs/adr/`
- **THEN** the new ADRs on the CodeQL bundle, SBOM attestation and running the image under test appear in `docs/adr/README.md`
