# iac Specification

## Purpose

Finds security misconfigurations in infrastructure as code, Kubernetes and Helm manifests and
Dockerfiles before they are applied or built.

## Requirements

### Requirement: Infrastructure code is scanned with checkov
When `iac` is `true` (the default), the `iac` job SHALL run checkov over `working-directory` from the binary pinned in `versions.json` and verified by SHA-256, with downloads from the vendor platform turned off, and with its secrets and GitHub Actions frameworks turned off because gitleaks and zizmor own those concerns. Locations SHALL be repository-relative. The tool name SHALL be `checkov`.

#### Scenario: Planted Kubernetes and Terraform misconfiguration
- **WHEN** the e2e call scans `tests/fixtures/iac/planted`, holding a privileged Deployment with `hostNetwork: true` and a Terraform security group open to `0.0.0.0/0` on port 22
- **THEN** `checkov.scan.json` lists `CKV_K8S_16`, `CKV_K8S_19` and `CKV_AWS_24` as failed checks at those files, with paths starting `tests/fixtures/iac/planted/`

#### Scenario: Hardened manifests
- **WHEN** the job scans `tests/fixtures/iac/clean`
- **THEN** no finding is `HIGH` or above and the job passes with default gates

### Requirement: Skipped frameworks are reported
When a Helm chart or Kustomize file is found under `working-directory` and `helm` or `kustomize` is not on `PATH`, the IaC job SHALL write a notice naming the checkov framework that was skipped.

#### Scenario: Missing Helm binary
- **WHEN** the unit tests run the checkov action script with a stubbed `checkov`, no `helm` on `PATH` and a `Chart.yaml` under `working-directory`
- **THEN** the script writes a notice that the Helm framework was skipped

### Requirement: Checkov findings get severities from a curated map
checkov reports no severity without a vendor account, so each failed check SHALL take its severity from `.github/actions/checkov/severity-map.json`, and unmapped checks SHALL be `MEDIUM`. Every ID in the map SHALL exist in the pinned checkov version.

#### Scenario: Mapped check
- **WHEN** checkov fails `CKV_K8S_16` (privileged container)
- **THEN** the normalised finding is `CRITICAL`

#### Scenario: Stale map entry
- **WHEN** the map names a check ID that the pinned checkov does not list
- **THEN** the unit tests fail and name the ID

### Requirement: Dockerfiles are linted with hadolint
The `iac` job SHALL find every `Dockerfile`, `Dockerfile.*`, `*.Dockerfile` and `Containerfile` under `working-directory`, outside `exclude-paths`, and lint them with hadolint. The tool name SHALL be `hadolint`. When none exist, the summary SHALL say so and the tool SHALL pass.

#### Scenario: Bad Dockerfile
- **WHEN** the job scans `tests/fixtures/iac/planted/Dockerfile`, which uses `FROM ubuntu:latest` and ends with `USER root`
- **THEN** `hadolint.scan.json` lists `DL3007` and `DL3002` at that file

#### Scenario: Repository without Dockerfiles
- **WHEN** no Dockerfile exists under `working-directory`
- **THEN** the hadolint summary says no Dockerfiles were found and the IaC job is not failed by hadolint

### Requirement: Hadolint severities use levels and overrides
hadolint `error` SHALL map to `HIGH`, `warning` to `MEDIUM`, and `info` and `style` to `LOW`, except where `.github/actions/hadolint/severity-map.json` overrides a rule. The override map SHALL rank `DL3002` (last user is root) as `HIGH`.

#### Scenario: Root user override
- **WHEN** hadolint reports `DL3002` at warning level
- **THEN** the normalised finding is `HIGH`

### Requirement: IaC gate and exclusions cover both tools
checkov and hadolint findings SHALL be gated by `iac-fail-on` (default `HIGH`) and excluded by `iac-exclusions`, whose IDs are checkov check IDs or hadolint rule IDs. Inline skip comments of each tool SHALL be honoured as the tool defines.

#### Scenario: Default gate on the planted fixture
- **WHEN** the gate tests run the IaC actions on `tests/fixtures/iac/planted` with default inputs
- **THEN** the enforce step's outcome is `failure` and its errors name checkov, hadolint and `iac-fail-on`

#### Scenario: Excluded hadolint rule
- **WHEN** `iac-exclusions` holds `DL3002,2027-01-15` and today is before that date
- **THEN** the `DL3002` finding is reported as excluded

### Requirement: IaC scanners never load configuration from the scanned repository
Before checkov runs, the job SHALL delete `.checkov.yaml` and `.checkov.yml` (files or links) from `working-directory`, because checkov loads them from the scanned directory even with `--config-file` and they can name external checks, which are Python. hadolint SHALL get a configuration file from outside the workspace that ignores no rule, so a `.hadolint.yaml` in the repository is never loaded. The findings document's notes SHALL name each file that was deleted or ignored.

#### Scenario: Configuration that loads external checks
- **WHEN** the unit tests run the checkov action script on a `working-directory` holding a `.checkov.yaml` that sets `external-checks-dir` to a directory with a Python check
- **THEN** the stubbed checkov sees no `.checkov.yaml`, the Python check never runs, and the document notes name the deleted file

#### Scenario: Repository hadolint configuration
- **WHEN** the unit tests run the hadolint action script on a repository whose `.hadolint.yaml` ignores `DL3007` and `DL3002`
- **THEN** the stubbed hadolint receives `--config` with a file outside the repository holding `ignored: []`, and the document notes name `.hadolint.yaml`
