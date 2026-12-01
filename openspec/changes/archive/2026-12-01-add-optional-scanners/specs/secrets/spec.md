## ADDED Requirements

### Requirement: TruffleHog scans the same commits as gitleaks
When `trufflehog` is `true`, the `trufflehog` job SHALL scan `working-directory`, honouring `exclude-paths`, over the commits that gitleaks reads for the same `secrets-history` and event, without also scanning the whole working tree. Where gitleaks reads no commits (`none`, or `changes` on other events) it SHALL scan the working tree, and `full` SHALL scan the whole history of the checked-out ref. The tool name SHALL be `trufflehog`.

#### Scenario: Pull request range
- **WHEN** the event is `pull_request`, `secrets-history` is unset, and only the head commit adds a secret
- **THEN** the scan covers the commits from the base to the head and reports that secret with the head commit's SHA

#### Scenario: Push that creates a branch
- **WHEN** the event is a push whose `before` commit is all zeros and `secrets-history` is unset
- **THEN** the job scans the pushed head commit only and says so in the summary

#### Scenario: Push after a force-push
- **WHEN** the event is a push whose `before` commit is not in the fetched history
- **THEN** the job scans from the merge base with the default branch to the pushed head, and writes a notice naming that range

#### Scenario: Full history
- **WHEN** `secrets-history: full` and the event is `pull_request`
- **THEN** the scan covers the full history of the checked-out ref

#### Scenario: Excluded path
- **WHEN** `exclude-paths: tests/fixtures/trufflehog/planted` and the only match in history is in that directory
- **THEN** the report holds no findings

### Requirement: TruffleHog ranges resolve to commits that exist
The job SHALL pass TruffleHog full commit hashes only. Like the gitleaks job, before scanning a pull request range it SHALL check that the head commit is in the clone. When it is not, as for a fork's pull request on `pull_request_target`, it SHALL fetch the pull request head without checking it out, and fall back to the full history with a notice if that fetch fails.

#### Scenario: Fork pull request on pull_request_target
- **WHEN** the unit tests compute the range for a `pull_request_target` event whose head commit is missing from a stub clone and the stubbed fetch of `pull/<number>/head` succeeds
- **THEN** the range runs from the base commit to the fetched head, given as full hashes, and nothing is checked out

#### Scenario: Head cannot be fetched
- **WHEN** the head commit is missing and the stubbed fetch fails
- **THEN** the range is the full history and a notice says why

### Requirement: TruffleHog reports verified secrets by default
`trufflehog-results` SHALL accept `verified` (the default) or `verified,unknown`. A verified result is one that TruffleHog confirmed as live with its issuer. An unknown result is one whose check ended in an error. Unverified results SHALL never be reported, and the plan SHALL reject any other value.

#### Scenario: Default hides unverified matches
- **WHEN** the action test runs the TruffleHog action with default `trufflehog-results` and a fixture detector whose local verification endpoint answers `403`
- **THEN** the report holds no finding for the planted match

#### Scenario: Unknown results on request
- **WHEN** `trufflehog-results: verified,unknown` and a match's verification endpoint cannot be reached
- **THEN** the report holds that finding, marked unknown

### Requirement: TruffleHog output is reduced to an allow-list
The job SHALL keep TruffleHog's raw output in a file outside the workspace, readable only by the runner user, and delete it before the step ends. Each finding SHALL keep only the detector name, the custom detector's configured name, verification state, file, line, commit and fingerprint. Every other field, current or future, SHALL be dropped. The job SHALL upload no native TruffleHog report.

#### Scenario: Planted value is absent from every output
- **WHEN** the scan reports a secret whose value is `S`
- **THEN** neither the job log, the `trufflehog.scan.json` and `trufflehog.scan.sarif` artifacts, the step summary nor the rendered PR comment body contains `S`

#### Scenario: Custom detector name in the title
- **WHEN** the custom detector `OswFixtureToken` matches and TruffleHog reports its detector name as `CustomRegex`
- **THEN** the finding's `rule` and title name `OswFixtureToken`

### Requirement: TruffleHog's log is checked before it is shown
Before showing TruffleHog's own log, the job SHALL search it for every raw value of length 8 or more from the scan, ignoring empty values. On a match it SHALL withhold the log and fail with an error about a possible leak, and still write no value anywhere.

#### Scenario: Log guard
- **WHEN** TruffleHog's own log output contains a raw value from the scan
- **THEN** the job withholds that log, fails with an error about a possible leak, and still writes no value anywhere

#### Scenario: Empty and multi-line values do not trip the guard
- **WHEN** the unit tests run the guard on stored output with an empty `RawV2` and a multi-line private key value, against a log that holds neither
- **THEN** the guard passes and shows the log

### Requirement: Each TruffleHog finding has a stable fingerprint
Each finding's `id` SHALL be `TH-` followed by the first 16 hexadecimal characters of the SHA-256 of TruffleHog's detector name, a newline, and the raw secret (the two-part form when TruffleHog gives one). The same secret SHALL keep the same fingerprint in every commit and file.

#### Scenario: Same secret in two files
- **WHEN** the same credential appears in two files
- **THEN** both findings have the same `id`

### Requirement: TruffleHog gate ranks verified above unknown
Verified findings SHALL be `CRITICAL` and unknown findings `HIGH`. They SHALL be gated by `trufflehog-fail-on` (default `HIGH`), so by default every reported finding fails the job. They SHALL be excluded by `trufflehog-exclusions`, whose IDs are `TH-` fingerprints.

#### Scenario: Verified secret fails by default
- **WHEN** the scan reports one verified secret with default inputs
- **THEN** the job fails naming trufflehog and `trufflehog-fail-on`, and the PR comment tells the author to revoke the credential, not only delete it

#### Scenario: Unknown result below the gate
- **WHEN** `trufflehog-results: verified,unknown`, `trufflehog-fail-on: CRITICAL` and the scan reports only unknown results
- **THEN** the job passes and the summary lists them as not blocking

#### Scenario: Fingerprint exclusion
- **WHEN** `trufflehog-exclusions` holds a finding's `TH-` fingerprint with a date 30 days ahead
- **THEN** the finding is reported as excluded and the job passes

### Requirement: Callers can add custom detectors
`trufflehog-config` SHALL accept a repository-relative path to a TruffleHog configuration file. The job SHALL pass it to TruffleHog. The plan SHALL apply the repository path rules to it, and the job SHALL fail, naming the input and the path, when the file does not exist.

#### Scenario: Custom detector with a local verifier
- **WHEN** `trufflehog-config` points at a file that defines a custom regex detector whose verification endpoint answers `200`
- **THEN** a planted match of that detector is reported as verified

#### Scenario: Missing file
- **WHEN** `trufflehog-config: .github/trufflehog.yaml` and that file does not exist
- **THEN** the job fails before scanning, with an error naming `trufflehog-config` and the path
