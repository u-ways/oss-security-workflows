## ADDED Requirements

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
