## ADDED Requirements

### Requirement: OSV-Scanner checks the exact versions in lockfiles
When `osv-scanner` is `true`, the `osv-scanner` job SHALL scan `working-directory` recursively with OSV-Scanner. Transitive resolution of manifests and call analysis SHALL be off, so only package versions written in lockfiles or declared in manifests are matched and no repository code is built or run. The tool name SHALL be `osv-scanner`.

#### Scenario: Vulnerable pinned dependency is found
- **WHEN** the job scans `tests/fixtures/osv-scanner/planted`, whose `requirements.txt` pins `jinja2==2.10`
- **THEN** `osv-scanner.scan.json` lists a finding for `jinja2` `2.10` with `GHSA-462w-v97r-4m45` among its ID and aliases, severity `HIGH` and `fixable: true`

#### Scenario: Resolution and call analysis are off
- **WHEN** the unit tests run the OSV-Scanner action script with a stub binary that records its arguments
- **THEN** the arguments include `--no-resolve`, `--no-call-analysis=all` and `--config` naming an empty file outside the workspace

### Requirement: Repository OSV-Scanner configuration does not hide findings
The job SHALL run OSV-Scanner with an empty configuration override, so `osv-scanner.toml` files in the repository cannot ignore findings outside the time-boxed exclusions. The step summary SHALL list any such files it found and name the exclusion inputs to use instead.

#### Scenario: Repository ignore file
- **WHEN** the unit tests normalise the stored native report of a run over a directory whose `osv-scanner.toml` ignores `GHSA-462w-v97r-4m45`
- **THEN** the golden findings document still holds that finding as active, and the summary notes name the ignored file and `osv-scanner-exclusions`

### Requirement: Malicious-package advisories always rank Critical
A finding whose ID or any alias starts with `MAL-` SHALL be `CRITICAL`, whatever its CVSS score, and its title SHALL start `Malicious package:`. The shared gate rule then counts it under `|fixed` too, because removing the package is the fix.

#### Scenario: Malicious package fails the default gate
- **WHEN** the scanned directory holds a `package-lock.json` that resolves `flatmap-stream` `0.1.1`
- **THEN** the report lists `MAL-2025-20690` as `CRITICAL` with a `Malicious package:` title, and the default `osv-scanner-fail-on` gate is breached

#### Scenario: Fixed filter does not hide malware
- **WHEN** `osv-scanner-fail-on: HIGH|fixed` and a `MAL-` finding has no fixed version
- **THEN** the finding still breaches the gate, and its `fixable` stays `false`

### Requirement: OSV findings get one severity each
Each OSV-Scanner vulnerability group SHALL become one finding, with the group's first ID as `id` and its other IDs and aliases as `aliases`. Its severity SHALL come from the group's highest CVSS score (9.0 or more `CRITICAL`, 7.0 or more `HIGH`, 4.0 or more `MEDIUM`, above 0 `LOW`). Without a score, the advisory database severity SHALL be used, with `MODERATE` read as `MEDIUM`. Otherwise it SHALL be `UNKNOWN`.

#### Scenario: Score sets the severity
- **WHEN** a group's highest CVSS score is `7.5`
- **THEN** the finding is `HIGH`

#### Scenario: Unrated finding is reported only
- **WHEN** a non-malicious group has no CVSS score and no database severity
- **THEN** the finding is `UNKNOWN` and does not breach any gate

### Requirement: OSV gate and exclusions
OSV-Scanner findings SHALL be gated by `osv-scanner-fail-on`, default `HIGH|fixed`. They SHALL be excluded by the active lines of both `sca-exclusions` and `osv-scanner-exclusions`, so one exclusion covers the same flaw for grype and OSV-Scanner. An ID in both inputs SHALL count once, with the `osv-scanner-exclusions` line winning, and expiry notices SHALL name the input the line came from.

#### Scenario: Fixed suffix accepted
- **WHEN** a caller sets `osv-scanner-fail-on: MEDIUM|fixed`
- **THEN** `Plan` accepts it

#### Scenario: SCA exclusion covers the OSV finding
- **WHEN** `sca-exclusions` holds `CVE-2019-10906` with a date 30 days ahead, and OSV-Scanner reports the group containing `GHSA-462w-v97r-4m45` with alias `CVE-2019-10906`
- **THEN** the OSV-Scanner finding is reported as excluded and does not breach the gate

#### Scenario: Same ID in both inputs
- **WHEN** the unit tests merge `sca-exclusions` holding `CVE-2019-10906,2027-01-10` with `osv-scanner-exclusions` holding `CVE-2019-10906,2027-01-20` and evaluate them on 2027-01-15
- **THEN** the merge succeeds without a duplicate-ID error, the OSV-Scanner finding is excluded until 2027-01-20, and the OSV-Scanner report writes no expiry notice naming `sca-exclusions`

#### Scenario: Fixture path excluded
- **WHEN** `exclude-paths: tests/fixtures` and the only vulnerable lockfile is under `tests/fixtures/osv-scanner/planted`
- **THEN** its findings are excluded by path and the gate passes

### Requirement: A directory without lockfiles is reported, not hidden
When OSV-Scanner finds no packages (exit code 128), the job SHALL pass with a warning annotation and a summary line saying no lockfiles were found. Any exit code other than 0, 1 or 128 SHALL fail the job as a scanner error.

#### Scenario: No lockfiles
- **WHEN** `working-directory` contains no file that OSV-Scanner recognises
- **THEN** the job passes, and both a warning annotation and the step summary say no lockfiles were found

#### Scenario: Scanner error
- **WHEN** OSV-Scanner exits with code 127
- **THEN** the job fails with an error saying the scanner failed, not that vulnerabilities were found
