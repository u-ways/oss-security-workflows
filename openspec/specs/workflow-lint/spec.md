# workflow-lint Specification

## Purpose

Finds security weaknesses and errors in a repository's GitHub Actions workflows and actions, such
as template injection, unpinned actions and excessive permissions, before they run.

## Requirements

### Requirement: Workflows are audited with zizmor
When `workflow-lint` is `true` (the default), the `workflow-lint` job SHALL run zizmor over the workflows and actions under `workflow-lint-root` (default `.`), with the job token for online audits. `workflow-lint-root`, not `working-directory`, SHALL choose what both workflow tools lint, and the README inputs table SHALL say so. The tool name SHALL be `zizmor`.

#### Scenario: Planted template injection
- **WHEN** the e2e call sets `workflow-lint-root: tests/fixtures/workflow-lint/planted`, whose `.github/workflows/` holds a workflow that interpolates `${{ github.event.issue.title }}` in a `run` block
- **THEN** `zizmor.scan.json` lists a `template-injection` finding whose path starts with `tests/fixtures/workflow-lint/planted/.github/workflows/`, at the interpolating line

#### Scenario: Clean workflow
- **WHEN** the e2e call sets `workflow-lint-root: tests/fixtures/workflow-lint/clean`
- **THEN** both reports list at least one linted file under that directory, no finding is `HIGH` or above, and the call passes with default gates

### Requirement: Workflows are checked with actionlint
The `workflow-lint` job SHALL run actionlint over every `*.yml` and `*.yaml` file in `<workflow-lint-root>/.github/workflows/`. The tool name SHALL be `actionlint`. When no workflow file exists, both tools SHALL report that nothing was found and pass.

#### Scenario: Invalid expression
- **WHEN** the e2e call lints `tests/fixtures/workflow-lint/planted`, whose workflow uses an undefined context property in an expression
- **THEN** `actionlint.scan.json` lists an `expression` finding at that line

#### Scenario: Repository without workflows
- **WHEN** `<workflow-lint-root>/.github/workflows/` does not exist
- **THEN** the summary says no workflows were found and the job passes

### Requirement: Workflow findings use the shared severity scale
zizmor `high`, `medium`, `low` and `informational` SHALL map to `HIGH`, `MEDIUM`, `LOW` and `LOW`. actionlint `credentials` findings SHALL be `HIGH`, `shellcheck` and `pyflakes` findings `LOW`, and every other kind `MEDIUM`. Findings SHALL be gated by `workflow-lint-fail-on` (default `HIGH`) and excluded by `workflow-lint-exclusions`, whose IDs are zizmor audit IDs or actionlint kinds.

#### Scenario: Default gate on the planted fixture
- **WHEN** the gate tests run the workflow-lint actions with `workflow-lint-root: tests/fixtures/workflow-lint/planted` and default inputs
- **THEN** the enforce step's outcome is `failure` and its errors name zizmor and `workflow-lint-fail-on`

#### Scenario: Shellcheck noise
- **WHEN** actionlint reports only `shellcheck` findings
- **THEN** they are `LOW` and the default gate passes
