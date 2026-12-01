# Spec Delta

## Purpose

Stops secrets from being committed, by scanning the working tree and the commits a change adds
with gitleaks, without ever repeating a secret value in logs, reports or comments.

## ADDED Requirements

### Requirement: The working tree is scanned for secrets
When `secrets` is `true` (the default), the `secrets` job SHALL run gitleaks over the files in `working-directory`, honouring `exclude-paths`. The tool name SHALL be `gitleaks`.

#### Scenario: Planted secret
- **WHEN** the e2e call scans `tests/fixtures/secrets/planted`, whose `settings.py` assigns a high-entropy value to `api_key`
- **THEN** after deduplication `gitleaks.scan.json` lists exactly one `generic-api-key` finding at that file and line, on a pull request that adds the file as on any other event

#### Scenario: Clean tree
- **WHEN** the job scans `tests/fixtures/secrets/clean`
- **THEN** `gitleaks.scan.json` has no findings and the job passes with default gates

### Requirement: Changed commits are scanned for secrets
With `secrets-history: changes` (the default) the job SHALL also scan the commits between the pull request's base and head on `pull_request` and `pull_request_target` events, and between the pushed range on `push` events, so that a secret added and then removed in the same change is still caught. On other events `changes` SHALL scan only the working tree. `full` SHALL scan the whole history and `none` only the working tree.

#### Scenario: Secret removed in a later commit
- **WHEN** the unit tests build a temporary git repository with one commit adding a secret and a second deleting it, and run the pinned gitleaks with the `--log-opts` the action computes for that pull request range
- **THEN** the report holds the secret with the commit that added it

#### Scenario: Push that creates a branch
- **WHEN** the event is a push whose `before` commit is all zeros
- **THEN** the job scans the pushed head commit only and says so in the summary

### Requirement: A pull request head missing from the clone is fetched without checkout
Before scanning a pull request range, the job SHALL check that the head commit is in the clone. When it is not, as for a fork's pull request on `pull_request_target`, it SHALL fetch `pull/<number>/head` without checking it out, and SHALL scan the whole history with a notice saying why if that fetch fails.

#### Scenario: Fork pull request on pull_request_target
- **WHEN** the unit tests compute the range for a `pull_request_target` event whose head commit is missing from a temporary clone and the stubbed fetch of `pull/<number>/head` succeeds
- **THEN** the range runs from the base commit to the fetched head, and nothing is checked out

#### Scenario: Head cannot be fetched
- **WHEN** the head commit is missing and the stubbed fetch fails
- **THEN** the job scans the whole history and writes a notice saying the pull request head could not be fetched

### Requirement: A missing push range start does not fail the scan
When a push's `before` commit is not in the fetched history (it was force-pushed away), the job SHALL scan from the merge base with the default branch to the pushed head, or the head commit alone when there is no merge base, and SHALL write a notice naming the range.

#### Scenario: Force-pushed range start
- **WHEN** the unit tests run the range computation for a push whose `before` commit is missing from the temporary repository
- **THEN** it chooses `<merge base>..<after>`, writes a notice naming that range, and does not fail

### Requirement: Tree and history findings are merged once
The working-tree run and the history run SHALL be merged into one report, keeping the history finding because it names the commit. A working-tree finding SHALL merge into a history finding of the same file and rule at the same start line or, when a later commit moved the line, with the same entropy; each history finding SHALL absorb at most one working-tree finding. Each finding's `id` SHALL be its gitleaks fingerprint and its aliases SHALL include its own working-tree form `<file>:<rule>:<line>` and the working-tree fingerprint it absorbed, so one exclusion in the current working-tree form covers the secret in both modes. `docs/REPORTING.md` SHALL document both fingerprint forms.

#### Scenario: Same secret in both runs
- **WHEN** the unit tests merge stored tree and history reports that both hold the same file, line and rule
- **THEN** the merged report holds one finding whose `id` is the history fingerprint and whose aliases include the tree fingerprint

#### Scenario: Line moved after the commit that added the secret
- **WHEN** the unit tests run the pinned gitleaks on a pull request whose first commit adds a secret at line 1 of `settings.py` and whose second commit inserts three lines above it
- **THEN** the merged report holds one finding, the history fingerprint of line 1, whose aliases include `settings.py:generic-api-key:4`, and an exclusion of `settings.py:generic-api-key:4` leaves the gate passed

#### Scenario: Invalid history mode
- **WHEN** a caller sets `secrets-history: all`
- **THEN** `Plan` fails, listing `changes`, `full` and `none`

### Requirement: Secret values never leave the scanner
gitleaks SHALL run with full redaction. No log line, artifact, SARIF file, summary or PR comment SHALL contain a secret value or its unredacted match.

#### Scenario: Planted value is absent from every output
- **WHEN** the e2e assertions search every artifact of the planted secrets call for the planted value
- **THEN** none contains it

### Requirement: The caller's gitleaks configuration is respected
When `working-directory` contains `.gitleaks.toml`, the scan SHALL use it, extended with the path exclusions. Otherwise it SHALL use gitleaks' built-in rules. A `.gitleaksignore` file SHALL be honoured as gitleaks defines.

#### Scenario: Custom rule
- **WHEN** the unit tests run the pinned gitleaks with the action's generated configuration on a temporary directory whose `.gitleaks.toml` adds a rule for tokens starting `acme_`
- **THEN** a planted `acme_` token is reported under that rule

### Requirement: Secrets fail the default gate
Every gitleaks finding SHALL be `CRITICAL`. Findings SHALL be gated by `secrets-fail-on` (default `HIGH`) and excluded by `secrets-exclusions`, whose IDs are gitleaks fingerprints.

#### Scenario: Default gate on a planted secret
- **WHEN** the gate tests run the secrets actions on `tests/fixtures/secrets/planted` with default inputs
- **THEN** the enforce step's outcome is `failure` and its errors name gitleaks and `secrets-fail-on`

#### Scenario: Fingerprint exclusion
- **WHEN** `secrets-exclusions` holds the finding's working-tree fingerprint with a future date and the merged report kept the history finding for the same file, rule and line
- **THEN** the finding is reported as excluded and the gate passes
