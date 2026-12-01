# sca Specification

## Purpose

Finds known vulnerabilities in a repository's declared dependencies, refuses to pass a repository
whose dependencies it could not resolve, and reviews the dependencies a pull request adds.

## Requirements

### Requirement: Dependencies are scanned from an SBOM of the lockfiles
When `sca` is `true` (the default), the `sca` job SHALL build an SBOM of `working-directory` with syft, without running repository code, and SHALL scan that SBOM with grype using a freshly downloaded vulnerability database. The tool name SHALL be `grype`.

#### Scenario: Vulnerable lockfile
- **WHEN** the job scans `tests/fixtures/sca/planted`, whose `requirements.txt` pins `pyyaml==5.3` and whose `package-lock.json` pins `lodash` 4.17.15
- **THEN** `grype.scan.json` lists at least one High or Critical finding for each of `pyyaml` and `lodash`, each with its fixed version

#### Scenario: Clean lockfile
- **WHEN** the job scans `tests/fixtures/sca/clean`, whose `pyproject.toml` and `package.json` declare no dependencies and whose `uv.lock` and `package-lock.json` hold only the project itself
- **THEN** the published SBOM holds no packages other than the fixture's own projects, `grype.scan.json` has no findings, and the job passes with default gates

### Requirement: Dependency findings point at repository files
Every grype finding location SHALL be a repository-relative path: the normaliser SHALL strip the leading `/` that syft records relative to its scan root and prefix `working-directory`. The SARIF for grype SHALL be derived from the normalised document, so its rule IDs are the normalised finding IDs.

#### Scenario: Scan of a sub-directory
- **WHEN** the unit tests normalise the stored grype sample produced with `working-directory: tests/fixtures/sca/planted`
- **THEN** the `pyyaml` finding's location is `tests/fixtures/sca/planted/requirements.txt`, and the derived SARIF has `ruleId` `CVE-2020-1747` at that URI

### Requirement: Grype severities map onto the shared scale
Grype `Critical`, `High`, `Medium` and `Low` SHALL map to `CRITICAL`, `HIGH`, `MEDIUM` and `LOW`; `Negligible` SHALL map to `LOW` and `Unknown` to `UNKNOWN`. A finding SHALL be `fixable` when grype's fix state is `fixed`. The finding `id` SHALL be the CVE when grype reports one, with the GHSA and other IDs as aliases.

#### Scenario: Negligible finding
- **WHEN** grype reports a `Negligible` match
- **THEN** the normalised finding has severity `LOW`

### Requirement: Unresolvable manifests fail the scan
Before scanning, the job SHALL find dependency manifests under `working-directory`, skipping every `exclude-paths` entry and `.oss-security-workflows/`. It SHALL fail when a `package.json`, `pyproject.toml`, `Pipfile`, `Gemfile` or `composer.json` that declares dependencies has no lockfile in its directory or an ancestor directory inside `working-directory`. With `sca-require-lockfiles: false` this SHALL be a warning.

#### Scenario: Missing npm lockfile
- **WHEN** `working-directory` holds a `package.json` with dependencies and no `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml` or `bun.lock`
- **THEN** the job fails with an error naming the `package.json` path and the lockfiles it looked for

#### Scenario: Workspace member without its own lockfile
- **WHEN** `working-directory` is `.`, `packages/api/pyproject.toml` declares dependencies and the only `uv.lock` is at the repository root
- **THEN** the lockfile check passes for that manifest

#### Scenario: Lockfile check relaxed
- **WHEN** the same repository is scanned with `sca-require-lockfiles: false`
- **THEN** the job warns about the `package.json` and continues

#### Scenario: Missing Pipfile lock
- **WHEN** `working-directory` holds a `Pipfile` with packages and no `Pipfile.lock`
- **THEN** the job fails with an error naming the `Pipfile` path

#### Scenario: Manifests only under excluded paths
- **WHEN** the only manifests that declare dependencies lie under `exclude-paths: tests/fixtures`
- **THEN** the lockfile check and the zero-package check both pass and name no file

### Requirement: A lockfile above the working directory names where to scan from
Because syft scans only `working-directory`, a manifest whose nearest lockfile lies above `working-directory` SHALL fail the lockfile check with an error that names the lockfile's directory as the `working-directory` to use. With `sca-require-lockfiles: false` this SHALL be a warning.

#### Scenario: Workspace member scanned on its own
- **WHEN** `working-directory` is `packages/api`, its `pyproject.toml` declares dependencies and the only `uv.lock` is at the repository root
- **THEN** the job fails with an error naming `packages/api/pyproject.toml`, saying syft scans only `packages/api`, and telling the caller to set `working-directory` to `.`, the directory that holds the lockfile

### Requirement: An empty SBOM fails only when dependencies were declared
The job SHALL fail when at least one manifest that declares dependencies was found but the SBOM holds no dependency packages: packages other than the projects that the manifests themselves name, which syft lists from their lockfiles. A manifest that declares no dependencies SHALL NOT trigger this check or the lockfile check. With `sca-require-lockfiles: false` this SHALL be a warning.

#### Scenario: Manifest without dependencies
- **WHEN** `working-directory` holds only a `package.json` with no dependency fields and the SBOM holds only that project
- **THEN** the lockfile check and the zero-package check both pass

#### Scenario: Declared dependencies but nothing resolved
- **WHEN** the unit tests run the coverage check on a `pyproject.toml` that declares dependencies beside a `requirements.txt` syft could not read, with an SBOM that holds only the project itself
- **THEN** the check fails, saying the SBOM holds no dependency packages although dependencies are declared

### Requirement: Weakly resolved ecosystems produce warnings
The job SHALL warn, naming the file, when it finds `pom.xml`, a Gradle build without `gradle.lockfile`, a `Cargo.toml` without `Cargo.lock`, or a `.csproj` without `packages.lock.json`, because their transitive dependencies are not resolved without a build.

#### Scenario: Maven project
- **WHEN** `working-directory` holds a `pom.xml`
- **THEN** the job writes a warning that transitive Maven dependencies are not scanned and suggests committing an SBOM or lockfile

### Requirement: SCA gate and exclusions
The grype findings SHALL be gated by `sca-fail-on` (default `HIGH|fixed`) and excluded by `sca-exclusions`, whose IDs are CVE, GHSA or other vulnerability IDs.

#### Scenario: Default gate on the planted fixture
- **WHEN** the gate tests run the SCA actions on `tests/fixtures/sca/planted` with default inputs
- **THEN** the enforce step's outcome is `failure` and its errors name grype and `sca-fail-on`

### Requirement: Pull requests get a dependency review
When `dependency-review` is `true` (the default) and the event is `pull_request`, the `dependency-review` job SHALL read the dependency graph diff between the pull request's base and head commits and report every vulnerability in a dependency the pull request adds. The tool name SHALL be `dependency-review`.

#### Scenario: Pull request adds a vulnerable package
- **WHEN** the unit tests normalise the stored compare answer in which a pull request adds a lockfile entry for a package version with a High advisory
- **THEN** the normalised document lists the advisory's GHSA ID as `HIGH` with the manifest path as its location, and its derived SARIF has the same ID

#### Scenario: Not a pull request
- **WHEN** the event is `push`
- **THEN** the `dependency-review` job is skipped and `Result` shows "runs only on pull_request events"

### Requirement: Dependency review handles an unavailable dependency graph
When the dependency graph API answers that the feature is not available for the repository, the job SHALL write a notice and a summary saying the review could not run and why, and SHALL pass. Any other API error SHALL fail the job.

#### Scenario: Private repository without the dependency graph
- **WHEN** the unit tests run the dependency review script with a stubbed `gh` returning the stored 403 answer that GitHub gives when the dependency graph is not available on the repository
- **THEN** it exits successfully, writes a notice, and its job summary detail is "not available on this repository"

#### Scenario: Other API error
- **WHEN** the stubbed `gh` returns the stored 500 answer
- **THEN** the script fails with an error naming the compare API

### Requirement: Dependency review gate and exclusions
Advisory severities `critical`, `high`, `moderate` and `low` SHALL map to `CRITICAL`, `HIGH`, `MEDIUM` and `LOW`. Findings SHALL be gated by `dependency-review-fail-on` (default `HIGH`) and excluded by `dependency-review-exclusions`, whose IDs are GHSA IDs, and by `exclude-paths` on the manifest path.

#### Scenario: Moderate advisory with the default gate
- **WHEN** the unit tests normalise the stored compare answer in which a pull request adds a package with only a `moderate` advisory
- **THEN** the finding is `MEDIUM` and the default gate passes

### Requirement: Dependency review is proven at unit level
Dependency review SHALL be covered by unit tests against stored compare API answers rather than an e2e call, because only a pull request that really adds a vulnerable lockfile entry produces a dependency graph diff. `docs/E2E_TESTS.md` SHALL say so and record the self-scan report of the implementation pull request, which adds the planted SCA lockfiles, as one-off evidence.

#### Scenario: Stored answers cover each outcome
- **WHEN** the unit tests run
- **THEN** stored compare answers for a High advisory, a moderate advisory, a 403 unavailable answer and a 500 error are each normalised or handled as specified

### Requirement: SBOM and vulnerability scanners never load configuration from the scanned repository
syft and grype SHALL each get an empty configuration file written outside the workspace, so that a `.syft.yaml` or `.grype.yaml` in the scanned repository (exclude globs, ignore rules, another database URL) is never loaded. Each file found SHALL be named in a notice, and grype's in its findings document notes.

#### Scenario: Repository grype configuration
- **WHEN** the unit tests run the grype action script from a repository whose `.grype.yaml` ignores `CVE-2020-1747` and sets another database URL
- **THEN** the stubbed grype receives `-c` with an empty file outside the repository, and the document notes name `.grype.yaml` and point at `sca-exclusions`
