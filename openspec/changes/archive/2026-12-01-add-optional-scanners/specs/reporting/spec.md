## ADDED Requirements

### Requirement: Optional scanners report through the shared contract
The optional scanners SHALL follow the reporting contract of the default scanners, under the tool names `osv-scanner`, `codeql`, `trufflehog` and `zap`. Each optional scan job SHALL expose the `summary` output that `Result` reads. Native reports SHALL be uploaded for `osv-scanner` and `zap` only: CodeQL's native report is its SARIF, and TruffleHog's native output holds secret values.

#### Scenario: Artifact names
- **WHEN** all four optional scanners run with `artifact-slug: api`
- **THEN** the run holds `osv-scanner.scan.api.json`, `osv-scanner.scan.api.sarif`, `osv-scanner.scan.api.native.json`, `codeql.scan.api.json`, `codeql.scan.api.sarif`, `trufflehog.scan.api.json`, `trufflehog.scan.api.sarif`, `zap.scan.api.json` and `zap.scan.api.native.json`, and no other artifact from those four tools

#### Scenario: Result detail for an optional scanner
- **WHEN** the `trufflehog` job fails with two blocking findings
- **THEN** `Result` shows TruffleHog as failed with detail naming trufflehog and the count 2

### Requirement: Endpoint locations are not file paths
A finding located by `location.endpoint` SHALL never be matched against `exclude-paths` and SHALL never be rendered as a link to a source file. The step summary and PR comment SHALL show the endpoint as text.

#### Scenario: Endpoint finding in the summary
- **WHEN** the unit tests report a ZAP findings document whose finding has `location.endpoint` `GET /echo`, with `exclude-paths: echo`
- **THEN** the finding is not excluded by path, and the rendered summary shows `GET /echo` as text without a link

### Requirement: Malicious and code-quality findings are labelled in every view
A finding that the scanner marks as malicious (an OSV `MAL-` advisory) SHALL have a title starting `Malicious package:`. A CodeQL result without security severity SHALL have a title starting `Code quality:`. The step summary and PR comment SHALL show these titles as they are.

#### Scenario: Malicious label in the comment
- **WHEN** the unit tests render the PR comment body for an OSV-Scanner findings document holding `MAL-2025-20690`
- **THEN** the comment lists a finding whose title starts `Malicious package:`

## MODIFIED Requirements

### Requirement: Every tool produces a normalised findings document
Each tool run SHALL produce a JSON document with `schema: "oss-security-workflows/findings/v1"`, the tool name and version, the scan, the target, a `findings` array, severity `counts` and a `gate` object. Each finding SHALL hold `id`, `aliases`, `severity` (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `UNKNOWN`), `title`, `fixable`, `excluded`, and a repository-relative `location.path`, a `package`, or a `location.endpoint` (HTTP method and URL path of a scanned service).

#### Scenario: Golden normalisation
- **WHEN** the unit tests normalise each stored native report under `tests/samples/<tool>/`
- **THEN** the result equals the stored golden document byte for byte and validates against the schema checks

#### Scenario: Endpoint location
- **WHEN** the unit tests normalise a stored ZAP report whose alert's first instance is `GET http://target:8080/echo?msg=x`
- **THEN** the finding has `location.endpoint` `GET /echo` and no `location.path`

### Requirement: Report artifacts follow one naming scheme
Each tool run SHALL upload `<tool>.scan[.<slug>].json` (the normalised document), `<tool>.scan[.<slug>].sarif` when the tool produces SARIF, and `<tool>.scan[.<slug>].native.json` when the tool has a native JSON report that cannot hold secret values. Each artifact SHALL hold one file with the artifact's name, uploaded without archiving, and the README and FAQ SHALL state that such artifacts need `actions/download-artifact` v8 or later.

#### Scenario: Names with a slug
- **WHEN** opengrep runs with `artifact-slug: api`
- **THEN** the run has artifacts `opengrep.scan.api.json`, `opengrep.scan.api.sarif` and `opengrep.scan.api.native.json`

#### Scenario: Names without a slug
- **WHEN** gitleaks runs with `artifact-slug` unset
- **THEN** the run has artifacts `gitleaks.scan.json` and `gitleaks.scan.sarif`

#### Scenario: Native report that holds secrets
- **WHEN** the unit tests stage the reports of a TruffleHog run with `artifact-slug` unset
- **THEN** the staged names are `trufflehog.scan.json` and `trufflehog.scan.sarif`, and no `trufflehog.scan.native.json`

### Requirement: Some tools produce no SARIF in v1
`grant`, `scorecard` and `zap` SHALL produce no SARIF in this version, because their findings have no file location, and `docs/REPORTING.md` SHALL list them. Every other tool SHALL produce SARIF.

#### Scenario: Licence report without SARIF
- **WHEN** the unit tests stage the reports of a grant run with `upload-sarif: true`
- **THEN** the staged names are `grant.scan.json` and `grant.scan.native.json`, no SARIF upload is attempted, and no warning is written

#### Scenario: ZAP report without SARIF
- **WHEN** the unit tests stage the reports of a ZAP run with `upload-sarif: true`
- **THEN** the staged names are `zap.scan.json` and `zap.scan.native.json`, no SARIF upload is attempted, and no warning is written

### Requirement: SARIF upload to Code Scanning is opt-in
SARIF SHALL be uploaded to Code Scanning only when `upload-sarif` is `true` (default `false`), with category `<tool>` or `<tool>-<slug>`, to which CodeQL appends `/language:<language>` per analysed language. SARIF locations SHALL be repository-relative. The finding IDs in the SARIF file SHALL equal the IDs in the normalised document; when a tool's native SARIF cannot meet this, as for grype, the SARIF SHALL be derived from the normalised document.

#### Scenario: Upload on request
- **WHEN** `upload-sarif: true` and checkov runs with `artifact-slug: infra`
- **THEN** the SARIF is uploaded with category `checkov-infra`

#### Scenario: Same IDs in both reports
- **WHEN** the unit tests compare each golden SARIF file with its golden normalised document
- **THEN** the sets of finding IDs are equal

#### Scenario: CodeQL categories per language
- **WHEN** `upload-sarif: true`, `artifact-slug` is unset, and OSV-Scanner, TruffleHog and CodeQL (for `python`) run
- **THEN** the uploads use the categories `osv-scanner`, `trufflehog` and `codeql/language:python`

### Requirement: Severity gates use one grammar
Each scan SHALL have a `<scan>-fail-on` input taking `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` (case-insensitive) or empty for report only; `zap-fail-on` SHALL reject `CRITICAL`, which ZAP never reports. `sca-fail-on`, `osv-scanner-fail-on` and `container-scan-fail-on` SHALL also accept a `|fixed` suffix, which counts only findings with a fixed version or a `Malicious package:` title. A scan SHALL fail when an active finding is at or above the level; `UNKNOWN` findings SHALL never fail a gate.

#### Scenario: Fixed filter
- **WHEN** `sca-fail-on: HIGH|fixed` and the only High finding has no fixed version
- **THEN** the SCA gate passes and the summary lists the finding as not blocking

#### Scenario: Filter on a scan that does not support it
- **WHEN** a caller sets `sast-fail-on: HIGH|fixed`
- **THEN** `Plan` fails with an error listing the inputs that accept `|fixed`: `sca-fail-on`, `osv-scanner-fail-on` and `container-scan-fail-on`

#### Scenario: Malicious package under the fixed filter
- **WHEN** the unit tests gate a findings document holding one `CRITICAL` finding titled `Malicious package: flatmap-stream` with `fixable: false`, using `HIGH|fixed`
- **THEN** the gate is breached

#### Scenario: Critical on a scan without that level
- **WHEN** a caller sets `zap-fail-on: CRITICAL`
- **THEN** `Plan` fails with an error naming `zap-fail-on` and suggesting `HIGH`

#### Scenario: Report only
- **WHEN** `iac-fail-on` is empty and checkov reports High findings
- **THEN** the IaC job succeeds and the summary says how many findings would breach the default gate
