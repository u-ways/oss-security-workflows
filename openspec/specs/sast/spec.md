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
