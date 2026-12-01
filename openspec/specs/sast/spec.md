# sast Specification

## Purpose

Finds insecure code patterns in a repository with Opengrep, using only rules whose licence lets
anyone run them, and lets callers add their own rules.

## Requirements

### Requirement: Code is scanned with Opengrep
When `sast` is `true` (the default), the `sast` job SHALL run Opengrep over `working-directory`, honouring `exclude-paths`. Opengrep SHALL run only rules from local files; registry configs are rejected by `Plan`. The tool name SHALL be `opengrep`.

#### Scenario: Planted insecure code
- **WHEN** the e2e call scans `tests/fixtures/sast/planted`, which calls `subprocess.run(cmd, shell=True)` with request input in Python and `child_process.exec` with a template string in JavaScript
- **THEN** `opengrep.scan.json` is not empty and lists `python-subprocess-shell-true` and `js-child-process-exec-dynamic` at the planted lines

#### Scenario: Clean code
- **WHEN** the job scans `tests/fixtures/sast/clean`
- **THEN** `opengrep.scan.json` has no findings and the job passes with default gates

### Requirement: Opengrep's built-in ignore list is kept and documented
The scan SHALL keep Opengrep's built-in ignore list (including `test/`, `tests/`, `build/`, `vendor/` and `dist/`), which applies when the repository root has no `.semgrepignore`, and SHALL honour a root `.semgrepignore`, which replaces it. The README and FAQ SHALL list the built-in patterns and the override, and the step summary SHALL say when the built-in list applied.

#### Scenario: Built-in list noted in the summary
- **WHEN** the unit tests run the Opengrep action script with a stubbed `opengrep` on a directory with no root `.semgrepignore`
- **THEN** the step summary says the built-in ignore list applied and names `.semgrepignore` as the override

### Requirement: This repository's fixtures are visible to Opengrep
This repository SHALL commit a root `.semgrepignore` that replaces Opengrep's built-in list, so that its SAST fixtures under `tests/` are scanned by the e2e calls.

#### Scenario: Repository override
- **WHEN** the e2e call scans `tests/fixtures/sast/planted` in this repository, whose root `.semgrepignore` replaces the built-in list
- **THEN** the planted findings are reported although they lie under `tests/`

### Requirement: Rule IDs are reported as written
Opengrep SHALL run with `--no-rewrite-rule-ids`, so each finding's ID equals the `id` in its rule file. Before scanning, the job SHALL fail with an error naming both files when a caller rule's ID equals a default rule's ID or two caller rules share an ID.

#### Scenario: Bare rule ID
- **WHEN** the unit tests normalise the stored Opengrep sample produced from `.oss-security-workflows/.github/actions/opengrep/rules/python/python-subprocess-shell-true.yaml`
- **THEN** the finding `id` is `python-subprocess-shell-true` with no path prefix

#### Scenario: Rule ID clash
- **WHEN** a caller rule in `.opengrep/custom.yaml` has the ID `python-weak-hash`
- **THEN** the SAST job fails before scanning with an error naming `.opengrep/custom.yaml` and the default rule file that defines `python-weak-hash`

### Requirement: The default rule set is ours and MIT-licensed
The default rules SHALL be authored in this repository under `.github/actions/opengrep/rules/`, released under the repository's MIT licence, and SHALL NOT be copied from rule sets under the Semgrep Rules License, the Commons Clause or any other non-open-source licence. They SHALL cover Python, JavaScript and TypeScript, Go and shell.

#### Scenario: Licence header check
- **WHEN** the unit tests read every rule file
- **THEN** each rule has `metadata.license: MIT`, `metadata.source` pointing at this repository, a CWE and a `security-severity` score string from `0.1` to `10.0`

### Requirement: Every default rule is tested
Each default rule SHALL have a test target file with at least one `ruleid:` line it must match and one `ok:` line it must not match, and `just test-rules` SHALL run Opengrep's rule test mode with `--no-rewrite-rule-ids` over all of them.

#### Scenario: Rule regression
- **WHEN** a change to a rule stops it matching its `ruleid:` line
- **THEN** `just test-rules` fails and names the rule and the line

### Requirement: Callers can add their own rules
`sast-rules` SHALL accept repository-relative paths to rule files or directories, one per line. They SHALL run in addition to the default rules, or instead of them when `sast-default-rules` is `false`. Registry rule IDs and URLs SHALL be rejected, so that scans never depend on rules of unknown licence.

#### Scenario: Extra rule directory
- **WHEN** the e2e planted SAST call sets `sast-rules: tests/fixtures/sast/rules`, a directory holding the rule `fixture-print-call` that matches a planted line
- **THEN** findings from that rule appear in `opengrep.scan.json` alongside findings from the default rules

#### Scenario: Registry reference
- **WHEN** `sast-rules: p/default`
- **THEN** `Plan` fails, saying rule entries must be paths in the repository

#### Scenario: No rules at all
- **WHEN** `sast-default-rules: false` and `sast-rules` is empty
- **THEN** `Plan` fails, saying SAST would run without rules, and names both inputs

### Requirement: SAST severities come from rule metadata
A finding's severity SHALL come from the rule's `metadata.security-severity`, a score string from 0.1 to 10.0 as GitHub Code Scanning reads it: 9.0 or more `CRITICAL`, 7.0 or more `HIGH`, 4.0 or more `MEDIUM`, above 0 `LOW`. When a rule has no valid score, `ERROR` SHALL map to `HIGH`, `WARNING` to `MEDIUM` and `INFO` to `LOW`. Findings SHALL be gated by `sast-fail-on` (default `HIGH`) and excluded by `sast-exclusions`, whose IDs are rule IDs.

#### Scenario: Score sets the severity
- **WHEN** a rule has `security-severity: "8.0"` and `severity: WARNING`
- **THEN** its findings are `HIGH`

#### Scenario: Caller rule without security severity
- **WHEN** a caller rule has `severity: WARNING` and no `security-severity`
- **THEN** its findings are `MEDIUM` and do not breach the default gate

#### Scenario: Excluded rule
- **WHEN** `sast-exclusions` holds `python-weak-hash,2027-02-01` and today is before that date
- **THEN** findings of that rule are reported as excluded

#### Scenario: Default gate on the planted fixture
- **WHEN** the gate tests run the SAST actions on `tests/fixtures/sast/planted` with default inputs
- **THEN** the enforce step's outcome is `failure` and its errors name opengrep and `sast-fail-on`

### Requirement: Inline suppressions are honoured and counted
Opengrep's inline suppression comments SHALL suppress findings as Opengrep defines, and the step summary SHALL state how many findings were suppressed inline when Opengrep reports that number.

#### Scenario: Suppressed line
- **WHEN** the e2e call scans `tests/fixtures/sast/planted`, one of whose lines carries `# nosemgrep: python-subprocess-shell-true`
- **THEN** `opengrep.scan.json` has no finding at that line

### Requirement: CodeQL runs only where its terms allow
The `codeql` job SHALL run only on public repositories, and the plan SHALL skip it otherwise. With `codeql: true` on a public repository, `Plan` SHALL read the repository's detected licence and fail unless its `spdx_id` is on the plan's list of OSI-approved licences that GitHub detects. The error SHALL name `codeql` and the detected ID, and say that the CodeQL terms allow CI use only on open-source codebases hosted on GitHub.com.

#### Scenario: Public repository without a licence
- **WHEN** `codeql: true` on a public repository with no detected licence
- **THEN** `Plan` fails with an error that explains the CodeQL terms and names `codeql`, and no scan job runs

#### Scenario: Licence that is not OSI-approved
- **WHEN** `codeql: true` on a public repository whose detected licence is `CC0-1.0`
- **THEN** `Plan` fails with an error naming `codeql` and `CC0-1.0`

#### Scenario: Public repository with an open-source licence
- **WHEN** `codeql: true` on a public repository whose detected licence is `MIT`
- **THEN** the `codeql` job runs

### Requirement: CodeQL comes from the pinned bundle only
The `codeql` job SHALL install the CodeQL bundle whose version and SHA-256 are recorded in `versions.json`, and SHALL check that `codeql version` reports the pinned CLI version. It SHALL NOT use a CodeQL copy that is already on the runner, or the vendor's CodeQL analysis action. The tool name SHALL be `codeql`.

#### Scenario: Tampered bundle
- **WHEN** the downloaded bundle's SHA-256 differs from `versions.json`
- **THEN** the job fails before extracting it, with an error naming CodeQL and both digests

### Requirement: CodeQL analyses only languages that run no repository tooling
The `codeql` job SHALL create databases with build mode `none` and SHALL NOT run any build, package restore or build script. Accepted languages SHALL be `actions`, `c-cpp`, `javascript-typescript`, `python` and `ruby`. The plan SHALL reject `csharp`, `java-kotlin` and `rust`, which run repository build tooling even in build mode `none`, and `go` and `swift`, which need a build.

#### Scenario: Language that needs a build
- **WHEN** `codeql-languages: python,go`
- **THEN** `Plan` fails with an error that names `go` and says it needs a build, which this workflow does not run

#### Scenario: Language whose extractor runs build tooling
- **WHEN** `codeql-languages: java-kotlin`
- **THEN** `Plan` fails with an error that names `java-kotlin` and says it runs repository build tooling (Gradle or Maven, dotnet restore or `build.rs`), which this workflow does not run

### Requirement: CodeQL detects languages from the files it would scan
When `codeql-languages` is empty, the job SHALL detect languages from the git-tracked files under `working-directory` that no `exclude-paths` entry covers, by file extension. `actions` SHALL run only when listed. Files of a rejected language SHALL be skipped with a warning naming the language and the reason.

#### Scenario: Unsupported language detected
- **WHEN** `codeql-languages` is empty and the files in scope are Python and Go sources
- **THEN** the job analyses `python`, and a warning says `go` was skipped because it needs a build

#### Scenario: Language only under an excluded path
- **WHEN** `codeql-languages` is empty, the repository holds Python sources and JavaScript only under `tests/fixtures`, and `exclude-paths: tests/fixtures`
- **THEN** the job analyses `python` only

#### Scenario: Nothing to analyse
- **WHEN** `codeql-languages` is empty and no file in scope belongs to an accepted language
- **THEN** the job passes, and both a notice and the step summary say no supported language was found

### Requirement: Each CodeQL language is analysed on its own
The job SHALL create and analyse one database per language. When CodeQL reports that it found no source code for a listed language, the job SHALL skip that language with a summary note and continue with the others.

#### Scenario: Listed language without sources
- **WHEN** `codeql-languages: python,ruby` and the files in scope hold Python sources only
- **THEN** the report holds the Python results, the summary notes that `ruby` had no source code, and the job does not fail for that reason

### Requirement: CodeQL locations are repository-relative and honour path exclusions
The job SHALL use the repository root as the CodeQL source root and limit analysis to `working-directory`. Every SARIF location and findings `location.path` SHALL be relative to the repository root. Every `exclude-paths` prefix, including `.oss-security-workflows/`, SHALL be left out of the databases, and any remaining result under such a prefix SHALL be marked excluded by path.

#### Scenario: Planted fixture path
- **WHEN** the e2e call scans with `working-directory: tests/fixtures/codeql/planted` and `codeql-languages: python`
- **THEN** the planted finding's `location.path` is `tests/fixtures/codeql/planted/app.py`

#### Scenario: Exclusion under a working directory
- **WHEN** the unit tests render the CodeQL configuration for `working-directory: services/api` and `exclude-paths: services/api/tests`
- **THEN** it holds `paths: [services/api]` and `paths-ignore` entries for `services/api/tests/**` and `.oss-security-workflows/**`

#### Scenario: Fixture directory left out
- **WHEN** `exclude-paths: tests/fixtures` and the only vulnerable code is under `tests/fixtures/codeql/planted`
- **THEN** the report has no active findings and the gate passes

### Requirement: CodeQL query suite is chosen from a fixed list
`codeql-query-suite` SHALL accept `default`, `security-extended` or `security-and-quality`, with `default` as the default. They map to the bundle's `<language>-code-scanning.qls`, `<language>-security-extended.qls` and `<language>-security-and-quality.qls` suites. The plan SHALL reject any other value.

#### Scenario: Extended suite
- **WHEN** `codeql-query-suite: security-extended` and the language is `python`
- **THEN** the analysis runs `codeql/python-queries:codeql-suites/python-security-extended.qls`

### Requirement: CodeQL severity comes from security severity only
Each result's severity SHALL come from its rule's `security-severity` score with the same thresholds as the Opengrep rules: 9.0 or more `CRITICAL`, 7.0 or more `HIGH`, 4.0 or more `MEDIUM`, above 0 `LOW`. Results whose rule has no `security-severity` SHALL be `UNKNOWN` and shown as code-quality findings. Findings SHALL be gated by `codeql-fail-on` (default `HIGH`) and excluded by `codeql-exclusions`, whose IDs are CodeQL rule IDs.

#### Scenario: Planted injection fails the gate
- **WHEN** the job scans `tests/fixtures/codeql/planted`, which passes a Flask request argument to `subprocess.run` with `shell=True`, with `codeql-languages: python`
- **THEN** `codeql.scan.json` holds a `py/command-line-injection` finding with severity `CRITICAL` (security severity 9.8), and the default gate is breached

#### Scenario: Quality finding does not gate
- **WHEN** the only results come from rules without `security-severity`
- **THEN** the job passes and lists them as code-quality findings

#### Scenario: Excluded rule
- **WHEN** `codeql-exclusions` holds `py/command-line-injection` with a date 30 days ahead
- **THEN** findings of that rule are reported as excluded and do not breach the gate

### Requirement: CodeQL SARIF keeps one category per language
The `codeql` job SHALL write one SARIF file, `codeql.scan[.<slug>].sarif`, with one run per analysed language. Each run's category SHALL be `codeql[-<slug>]/language:<language>`. Repeated uploads then replace earlier results for the same language without mixing languages.

#### Scenario: Two languages in one report
- **WHEN** `codeql-languages: python,javascript-typescript` and `artifact-slug: api`
- **THEN** `codeql.scan.api.sarif` holds two runs with categories `codeql-api/language:python` and `codeql-api/language:javascript-typescript`
