## ADDED Requirements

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
