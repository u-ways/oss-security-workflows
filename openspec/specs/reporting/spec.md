# reporting Specification

## Purpose

Defines the one reporting contract that every scanner in the workflow follows, so findings look
the same, gate the same way and land in the same places whichever tool produced them.

## Requirements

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

### Requirement: Artifact retention is configurable
`artifact-retention-days` SHALL be an integer from 1 to 90, default 30, validated by `Plan` and applied to every report and SBOM artifact.

#### Scenario: Retention out of range
- **WHEN** a caller sets `artifact-retention-days: 0`
- **THEN** `Plan` fails with an error naming `artifact-retention-days` and the range 1 to 90

### Requirement: The artifact slug is sanitised
`artifact-slug` SHALL be lower-cased, every character outside `[a-z0-9._-]` replaced by `-`, repeated `-` collapsed, leading and trailing `-` removed, cut to 100 characters and stripped of a trailing `-` or `.`. A changed value SHALL produce a notice; a value that becomes empty SHALL fail `Plan`.

#### Scenario: Slug with spaces
- **WHEN** a caller sets `artifact-slug: "Worker Image"`
- **THEN** artifacts use `worker-image` and `Plan` writes a notice showing the change

#### Scenario: Slug of symbols only
- **WHEN** a caller sets `artifact-slug: "///"`
- **THEN** `Plan` fails with an error naming `artifact-slug`

### Requirement: Duplicate artifact names fail the scan
A report name SHALL be registered per job before upload and a second use in the same job SHALL fail before uploading. Because an unarchived upload does not refuse a name that already exists, after each upload the job SHALL list the run's artifacts with that name, and SHALL fail if another artifact with the name was created during the current run attempt, and only warn if it came from an earlier attempt.

#### Scenario: Two calls without slugs in one run
- **WHEN** after an upload the stubbed artifacts API lists another artifact with the same name created during the current run attempt, as when a workflow calls `security.yml` twice without `artifact-slug`
- **THEN** the gate record holds a duplicate-name failure whose message tells the caller to set `artifact-slug`, and enforce-gates fails the job

#### Scenario: Duplicate name inside one job
- **WHEN** the action tests register the same report name twice in one job
- **THEN** the second registration fails before uploading and the step outcome is `failure`

#### Scenario: Re-run of a failed job
- **WHEN** after an upload the stubbed artifacts API lists another artifact with the same name created before the current attempt started
- **THEN** the job warns that the run also holds the earlier attempt's artifact and does not fail for that reason

### Requirement: Failed uploads never decide the result
Artifact and SARIF uploads SHALL be allowed to fail. Each failed upload SHALL produce one `::warning` annotation naming the artifact or SARIF category. Artifact, SARIF and comment failures SHALL never fail a scan job; a duplicate artifact name is not an upload failure and is handled by its own requirement.

#### Scenario: Code Scanning unavailable
- **WHEN** the unit tests run the publish step with the SARIF upload outcome stubbed as `failure` (as on a private repository without Code Scanning) and no gate breached
- **THEN** it writes one warning naming the SARIF category and the gate record says the gate passed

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

### Requirement: Excluded results stay out of uploaded SARIF
The SARIF artifact SHALL keep every result, marking excluded ones with a `suppressions` entry. The SARIF uploaded to Code Scanning SHALL leave out every result that is excluded or carries a suppression, because Code Scanning opens alerts for suppressed results.

#### Scenario: Excluded finding and Code Scanning
- **WHEN** the unit tests prepare the reports of a findings document with one active and one excluded finding and `upload-sarif: true`
- **THEN** the SARIF artifact holds both results with a `suppressions` entry on the excluded one, and the SARIF prepared for upload holds only the active result

### Requirement: Every tool writes a step summary
Each tool run SHALL append a section to the job's step summary with the tool and version, the target, the gate and its outcome, a severity count table and the highest-severity active findings. The summary SHALL be written even when uploads fail or the gate is breached.

#### Scenario: Summary after a breach
- **WHEN** the grype gate is breached
- **THEN** the step summary shows the breach and the blocking findings before the job fails

### Requirement: One sticky PR comment per tool
On `pull_request` events with `post-pr-comment: true` (the default), each tool SHALL keep one comment per pull request whose first line is `<!-- oss-security-workflows:<tool>[:<slug>] -->`. It SHALL update the bot-authored comment with that first line, or create one when active findings exist. It SHALL not create a comment when there are no active findings, and SHALL update an existing comment to say the latest run found none.

#### Scenario: Second push updates the comment
- **WHEN** a pull request is pushed twice and opengrep finds issues both times
- **THEN** the pull request has exactly one opengrep comment, showing the second run's findings

#### Scenario: Clean scan creates no comment
- **WHEN** hadolint finds nothing on a pull request that has no hadolint comment
- **THEN** no hadolint comment is created

#### Scenario: Forked pull request
- **WHEN** the unit tests run the comment upsert with a stubbed `gh` that answers 403, as for a pull request from a fork
- **THEN** it warns that the comment could not be posted and exits successfully

### Requirement: Comment and summary content is rendered safely
Every value taken from a report SHALL be escaped before it reaches Markdown: `&`, `<`, `>`, `|` and backticks neutralised, line breaks replaced, each field cut to 200 characters, and links kept only when they use `https`. A comment SHALL stay below 60,000 characters and say when it was truncated. Findings links SHALL point at the pull request head commit.

#### Scenario: Hostile package name
- **WHEN** a finding's title contains `<img src=x onerror=alert(1)>` and a `|`
- **THEN** the rendered comment shows the text literally and the table keeps its columns

### Requirement: Report text forms no links, images or mentions
Rendering SHALL also neutralise `[` and `]` in every value taken from a report, so that report text forms no Markdown link or image, and SHALL put a zero-width space after every `@`, so that report text mentions no user or team.

#### Scenario: Links and mentions in report text
- **WHEN** a finding's title contains `see [docs](http://evil.example/x) ![p](http://evil.example/p.png) @octocat`
- **THEN** the rendered comment shows the text with no link, no image and no mention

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

### Requirement: Default gates are documented and applied
The defaults SHALL be: `sca-fail-on: HIGH|fixed`, `licences-fail-on: HIGH`, `sast-fail-on: HIGH`, `secrets-fail-on: HIGH`, `iac-fail-on: HIGH`, `workflow-lint-fail-on: HIGH`, `container-scan-fail-on: CRITICAL|fixed`, `dependency-review-fail-on: HIGH` and `scorecard-fail-on` empty. The normalised document SHALL record whether the default gate would be breached.

#### Scenario: Default gate recorded in report-only mode
- **WHEN** a caller sets `sca-fail-on: ""` and grype reports a fixable High vulnerability
- **THEN** `grype.scan.json` has `gate.breached: false` and `gate.default.breached: true`

### Requirement: Exclusions are time-boxed
Each scan SHALL have a `<scan>-exclusions` input of lines `ID,YYYY-MM-DD[,reason]`, ignoring blank lines and lines starting with `#`. An exclusion SHALL be active while today (UTC) is before the date. IDs SHALL match `^[A-Za-z0-9@][A-Za-z0-9:._/@+!%-]*$`. A finding matches when its `id` or an alias equals the ID. Excluded findings SHALL stay in every report, marked excluded.

#### Scenario: Active exclusion
- **WHEN** `sca-exclusions` holds `CVE-2026-1234,2027-01-31,waiting for upstream` and today is 2027-01-30
- **THEN** the finding is reported as excluded until 2027-01-31 and does not breach the gate

#### Scenario: Expiry is exclusive
- **WHEN** the same exclusion is evaluated on 2027-01-31
- **THEN** the finding gates again and a notice tells the caller to remove the expired line from `sca-exclusions`

#### Scenario: Alias match
- **WHEN** grype reports `GHSA-xxxx-yyyy-zzzz` with related `CVE-2026-1234` and the exclusion names the CVE
- **THEN** the finding is excluded

### Requirement: Exclusions are validated strictly
`Plan` SHALL fail on a malformed line, an invalid calendar date, a date more than 366 days after today, or an ID listed twice in one input, naming the input and the line number.

#### Scenario: Open-ended exclusion
- **WHEN** an exclusion's date is three years ahead
- **THEN** `Plan` fails, saying exclusions may last at most 366 days

### Requirement: Path exclusions apply to every scanner
`exclude-paths` SHALL take repository-relative path prefixes, separated by newlines or commas. Each entry SHALL be trimmed of surrounding whitespace and empty entries SHALL be dropped before validation. A finding whose location is an entry or lies under it SHALL be marked excluded by path in every scanner, and scanners SHALL skip those paths where they support it, translating each entry to the scanner's own path base. `.oss-security-workflows/` SHALL always be excluded.

#### Scenario: Fixture directory
- **WHEN** `exclude-paths: tests/fixtures` and gitleaks finds a secret in `tests/fixtures/secrets/planted/settings.py`
- **THEN** the finding is excluded by path and does not breach the gate

#### Scenario: Comma-separated entries with spaces
- **WHEN** a caller sets `exclude-paths: tests/fixtures, tests/samples, tests/sast-rules`
- **THEN** `Plan` succeeds and its `exclude-paths` output holds `tests/fixtures`, `tests/samples`, `tests/sast-rules` and `.oss-security-workflows`, one per line

#### Scenario: Exclusions under a working directory
- **WHEN** the unit tests translate `exclude-paths: services/api/tests, docs` for syft with `working-directory: services/api`
- **THEN** syft receives `./tests/**` and no entry for `docs`

### Requirement: Image findings are never excluded by path or linked
Findings of an image (`target.kind: image`) SHALL keep the path inside the image as their location, SHALL never be excluded by `exclude-paths`, and SHALL NOT link to files in the repository.

#### Scenario: Image path that starts with an entry
- **WHEN** a caller sets `exclude-paths: app` and the container scan finds a fixable `CRITICAL` in `/app/lib/python3.12/site-packages/PyYAML-5.3.dist-info/METADATA` inside the image
- **THEN** the finding is not excluded and `container-scan-fail-on: CRITICAL|fixed` is breached

#### Scenario: Image finding in the comment
- **WHEN** the unit tests render an image document whose finding lies at `app/lib/python3.12/site-packages/PyYAML-5.3.dist-info/METADATA`
- **THEN** the row shows that path as code and holds no link into the repository

### Requirement: Gates are enforced after reporting
Every scan job SHALL run all of its tools and reports before it applies the gates. Its last step SHALL fail the job, with one `::error` per breached gate naming the tool, the count of blocking findings, the `fail-on` input and the exclusions input, when any gate was breached or a duplicate name was found.

#### Scenario: Two tools in one job
- **WHEN** in the IaC job checkov breaches its gate and hadolint does not
- **THEN** both tools' reports, comments and summaries exist and the job then fails naming checkov

### Requirement: Scan jobs expose a summary
Each scan job SHALL output `summary`, a JSON object keyed by tool with `counts`, `blocking` and `gate` (`passed`, `failed` or `report-only`), which `Result` uses for its detail column.

#### Scenario: Result detail
- **WHEN** the SCA job fails because grant found two denied licences
- **THEN** `Result` shows SCA as failed with detail naming grant and the count 2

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
