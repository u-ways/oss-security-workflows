# container-scan Specification

## Purpose

Scans one container image per call for known vulnerabilities, whether it sits in a registry or
was just built and saved in the same run, so a caller can scan before it pushes.

## Requirements

### Requirement: One image is scanned per call
When `image` or `image-artifact` is set, the `container-scan` job SHALL build an SBOM of the image with syft and scan it with grype using a freshly downloaded vulnerability database. The tool name SHALL be `grype-image`. A caller that needs several images SHALL call the workflow once per image with a distinct `artifact-slug`.

#### Scenario: Planted image from a same-run tar
- **WHEN** CI builds `tests/fixtures/container-scan/planted` (an image from `scratch` carrying `PyYAML-5.3.dist-info`), saves it with `docker save`, uploads the tar and calls the workflow with `image-artifact`
- **THEN** `grype-image.scan.json` lists a Critical finding for `pyyaml` 5.3

#### Scenario: Clean image
- **WHEN** CI scans the image built from `tests/fixtures/container-scan/clean` (from `scratch`, one static file)
- **THEN** `grype-image.scan.json` has no findings and the job passes with default gates

### Requirement: Image references are validated and never assume latest
`image` SHALL hold one reference with a tag, a `sha256:` digest of 64 hex characters, or both. A reference without tag or digest, with whitespace, or with an invalid repository path SHALL fail `Plan`. Upper-case repository names SHALL be lower-cased with a notice.

#### Scenario: No tag or digest
- **WHEN** a caller sets `image: ghcr.io/acme/api`
- **THEN** `Plan` fails, saying the workflow never assumes `latest` and asking for a tag or digest

#### Scenario: Upper-case owner
- **WHEN** a caller sets `image: ghcr.io/Acme/api:1.2.3`
- **THEN** the scan uses `ghcr.io/acme/api:1.2.3` and a notice reports the change

#### Scenario: Invalid reference at the action level
- **WHEN** the action tests run `resolve-image` directly with `image: ghcr.io/acme/api` and `continue-on-error: true`
- **THEN** the step outcome is `failure`

### Requirement: Registry images are read with the narrowest credentials
For a registry image, syft SHALL read the image directly from the registry, with credentials only in that step's environment. It SHALL use `REGISTRY_USERNAME` and `REGISTRY_PASSWORD` when both are set, otherwise the job token for `ghcr.io`, otherwise anonymous access. When only one of the two secrets is set, the job SHALL warn and ignore it.

#### Scenario: Public image by digest
- **WHEN** a caller sets `image: registry.k8s.io/pause:3.10@sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a`
- **THEN** the image is scanned anonymously and `image-digest` holds the digest of the platform image that was scanned

#### Scenario: Access denied
- **WHEN** the unit tests run the syft image step with a stubbed `syft` that fails with a 401 or 403 registry answer
- **THEN** the step fails with an error that suggests granting `packages: read` for GHCR or passing `REGISTRY_USERNAME` and `REGISTRY_PASSWORD`

#### Scenario: Credential choice
- **WHEN** the unit tests run the syft image step with a stubbed `syft` that records its environment, for a `ghcr.io` image with no secrets, with both secrets, with only `REGISTRY_USERNAME`, and for a `docker.io` image with no secrets
- **THEN** the stub sees the job token for `ghcr.io`, the secrets when both are set, the job token plus a warning when only one is set, and no credentials for `docker.io`

### Requirement: Same-run tar artifacts hold exactly one image
`image-artifact` SHALL name an artifact from the current run that holds exactly one `.tar` file written by `docker save` with exactly one image. Attestation manifests (platform `unknown/unknown`, or the annotation `vnd.docker.reference.type: attestation-manifest`) SHALL NOT count as images. When `image` is also set it SHALL name a tag inside that tar and SHALL NOT carry a digest.

#### Scenario: Two images in one tar
- **WHEN** the tar's manifest lists two images
- **THEN** the job fails with an error saying one image per call is supported

#### Scenario: Build with provenance
- **WHEN** the unit tests resolve stored tar metadata of one image built with BuildKit provenance, whose index lists the platform manifest and an attestation manifest
- **THEN** the check counts one image and passes

#### Scenario: Digest with an artifact
- **WHEN** a caller sets both `image-artifact` and an `image` with a digest
- **THEN** `Plan` fails, naming both inputs

### Requirement: The scanned image is identified in outputs
For a tar, the workflow SHALL output `image-id`, the ID `docker image inspect --format '{{.Id}}'` reports after `docker load` of that tar under the image store that wrote it. It SHALL be empty for a registry image. `image-config-digest` SHALL hold the scanned platform image's config digest.

#### Scenario: Scan before push
- **WHEN** CI builds the planted image, saves and scans its tar, then runs `docker load` of the same tar in a later job on `ubuntu-26.04`
- **THEN** `docker image inspect --format '{{.Id}}'` of the loaded image equals the `image-id` output

### Requirement: The image ID follows the store that wrote the tar
A tar with an `index.json` and no legacy `repositories` file was written by the containerd store, and its `image-id` SHALL be the digest of the descriptor `index.json` names for the image: an image index when the build attached attestations, otherwise a single image manifest. A tar with a `repositories` file was written by the classic store, and its `image-id` SHALL be the config digest from `manifest.json`.

#### Scenario: Image ID under the containerd store
- **WHEN** the unit tests resolve stored tar metadata whose `index.json` names the image by an OCI image index
- **THEN** `image-id` is that index's digest and `image-config-digest` is the platform image's config digest

#### Scenario: Image ID of a containerd build without attestations
- **WHEN** the unit tests resolve stored tar metadata whose `index.json` names the image by a single image manifest and that has no `repositories` file
- **THEN** `image-id` is that manifest's digest and `image-config-digest` is the image's config digest

#### Scenario: Image ID under the classic store
- **WHEN** the unit tests resolve stored tar metadata from the classic store, in both the `<hex>.json` layout and the `blobs/sha256/<hex>` layout with its `index.json`
- **THEN** `image-id` and `image-config-digest` both equal the config digest

### Requirement: Registry digest and finding counts are output
The workflow SHALL output `image-digest`, the registry manifest digest of the scanned platform image (empty for a tar), and `image-counts`, a JSON object with the active findings per severity whatever their fix state plus a `fixable` object with the same keys counting only findings that have a fixed version. The README SHALL say which value to compare before pushing and that `image-counts` ignores fix state unless read through `fixable`.

#### Scenario: Counts for admission policies
- **WHEN** the planted image is scanned
- **THEN** `image-counts` is a JSON object with keys `critical`, `high`, `medium`, `low`, `unknown` and `fixable`, `critical` is at least 1, and `fixable` has the same five severity keys

### Requirement: Container gate and exclusions
Severities SHALL map as for the repository SCA scan. Findings SHALL be gated by `container-scan-fail-on` (default `CRITICAL|fixed`) and excluded by `container-scan-exclusions`, whose IDs are vulnerability IDs.

#### Scenario: Default gate on the planted image
- **WHEN** the gate tests run the container scan actions on the planted image tar with default inputs
- **THEN** the enforce step's outcome is `failure` and its errors name grype-image and `container-scan-fail-on`

### Requirement: ZAP scans the image under test as a running container
When `zap` is `true`, the `zap` job SHALL load the image named by `image` or `image-artifact` into the runner's Docker daemon. It SHALL start one container from it and run an OWASP ZAP API scan against that container only. The tool name SHALL be `zap`.

#### Scenario: Image from a same-run artifact
- **WHEN** `zap: true` and `image-artifact` names an artifact holding one saved image
- **THEN** the job loads that image, starts it by its image ID and scans it

#### Scenario: Image from a registry
- **WHEN** `zap: true` and `image` names a registry image by tag or digest
- **THEN** the job pulls exactly that reference and scans it

### Requirement: Registry credentials are gone before the container starts
To pull a registry image, the job SHALL choose credentials the same way the container scan does: `REGISTRY_USERNAME` and `REGISTRY_PASSWORD` when both are set, otherwise the job token for `ghcr.io`, otherwise anonymous. It SHALL use them only in the pull step, through a temporary Docker configuration directory. It SHALL delete that directory before it starts the container.

#### Scenario: No credential left behind
- **WHEN** the unit tests run the pull and start scripts with stubbed `docker` for a `ghcr.io` image and the job token
- **THEN** the temporary Docker configuration directory is deleted before the start command runs, and nothing is written under `~/.docker`

#### Scenario: Access denied
- **WHEN** the registry answers 401 or 403
- **THEN** the job fails with an error that suggests granting `packages: read` for GHCR or passing `REGISTRY_USERNAME` and `REGISTRY_PASSWORD`

### Requirement: The container under test is isolated
The container SHALL run on a Docker network created with `--internal`, publish no ports, drop all capabilities, set `no-new-privileges`, and run with a process limit of 512 and a memory limit of 2 GiB. It SHALL get no environment from the runner except the validated `KEY=VALUE` lines of `zap-container-env`. Its container and network names SHALL include the run ID, the attempt and the slug, and both SHALL be removed when the job ends, whatever the outcome.

#### Scenario: Start-up arguments
- **WHEN** the unit tests run the start script with stubbed `docker`, run ID 42, attempt 1 and slug `api`
- **THEN** the recorded arguments hold `--internal`, `--cap-drop ALL`, `no-new-privileges`, `--pids-limit 512`, `--memory 2g`, names containing `42-1-api`, and no `-p` or `--publish`

#### Scenario: Environment allow-list
- **WHEN** `zap-container-env` holds `APP_ENV=test` and the runner has `GITHUB_TOKEN` in its environment
- **THEN** the container's environment has `APP_ENV=test` and no `GITHUB_TOKEN`

#### Scenario: Malformed environment line
- **WHEN** `zap-container-env` holds a line `not a pair`
- **THEN** `Plan` fails with an error naming `zap-container-env` and the line number

#### Scenario: Clean-up after failure
- **WHEN** the scan step fails
- **THEN** a later step that always runs removes the container and the network

### Requirement: The containers that read the target are hardened and leave nothing behind
The readiness waiter and the ZAP scanner parse the target's answers, so they SHALL also drop all capabilities, set `no-new-privileges` and run with process and memory limits. The scanner SHALL run under a name that the clean-up removes, so a job cancelled mid-scan leaves no container or network behind.

#### Scenario: Scanner arguments
- **WHEN** the unit tests run the scan script with stubbed `docker`
- **THEN** the recorded `docker run` holds `--name <name>-zap`, `--cap-drop ALL`, `no-new-privileges`, `--pids-limit` and `--memory`

#### Scenario: Clean-up after a cancelled scan
- **WHEN** the unit tests run the stop script with stubbed `docker`
- **THEN** it removes the target, the waiter and the `-zap` scanner container by name, then the network

### Requirement: Output from the target cannot issue workflow commands
Text that the target or ZAP wrote, such as the target's log tail and the ZAP log, SHALL be printed with workflow commands stopped under a random token, so no line of it can act as `::error::`, `::add-mask::` or `::stop-commands::`.

#### Scenario: Forged workflow command in the target's log
- **WHEN** the stubbed target's log holds a line `::error title=Security: zap::forged by the target`
- **THEN** the wait failure prints that line between `::stop-commands::<token>` and `::<token>::`

### Requirement: ZAP waits for the OpenAPI document before scanning
The job SHALL poll `http://<container>:<zap-target-port><zap-openapi-path>` until it answers `200` with a JSON body that has an `openapi` or `swagger` key. Defaults SHALL be port `8080` and path `/openapi.json`. It SHALL fail when the container exits or `zap-ready-timeout-seconds` (default `90`) passes first, printing the container's exit code if any, its last 100 log lines, and a hint about binding to `0.0.0.0` and dropped capabilities.

#### Scenario: App is ready on the default port
- **WHEN** the container serves a valid OpenAPI 3.1.0 document at `/openapi.json` on port 8080 within 90 seconds
- **THEN** the scan starts

#### Scenario: App exits during start-up
- **WHEN** the action test runs the ZAP action on the clean fixture image without `zap-container-env: AUTH_ENABLED=false`, so the app exits at start-up
- **THEN** the step fails before the timeout with an error naming `zap-target-port`, `zap-openapi-path` and the container's exit code, followed by its last log lines

#### Scenario: App never becomes ready
- **WHEN** the container keeps running but never serves the document
- **THEN** the job fails after `zap-ready-timeout-seconds` with the same error and hint

### Requirement: Apps built from the companion template can be scanned
The README and `docs/OPTIONAL_SCANNERS.md` SHALL give the recipe for an app built from `fastapi-app-template`: `image-artifact` or `image`, the default port and path, and `zap-container-env: AUTH_ENABLED=false`. They SHALL say that ZAP then reaches every endpoint without credentials, and that apps which validate tokens against an identity provider cannot be scanned with authentication on.

#### Scenario: Template-like fixture
- **WHEN** the e2e call scans the clean ZAP fixture, which listens on port 8080 and exits at start-up unless `AUTH_ENABLED=false`, with `zap-container-env: AUTH_ENABLED=false` and default port and path
- **THEN** ZAP imports the fixture's OpenAPI document and the call passes

### Requirement: ZAP imports the OpenAPI document and runs passive and active rules
The scan SHALL import the OpenAPI document, wait for passive scanning, and run the active scan with ZAP's API scan policy, capped at `zap-max-minutes` minutes (default `10`). The ZAP image SHALL be pinned by version and digest in `versions.json` and run without update checks.

#### Scenario: Planted command injection is found
- **WHEN** the planted fixture passes a query parameter to a shell command and returns its output
- **THEN** `zap.scan.json` holds a `HIGH` finding from ZAP rule `90020` (Remote OS Command Injection) at endpoint `GET /echo`

#### Scenario: Time cap is rendered into the plan
- **WHEN** the unit tests render the ZAP plan with `zap-max-minutes: 2`
- **THEN** the active scan job's `maxScanDurationInMins` is `2`, and the golden plan file matches

### Requirement: ZAP's native report is reduced to an allow-list
The job SHALL upload ZAP's JSON report as `zap.scan[.<slug>].native.json` only after reducing each alert to an allow-list of fields: rule and alert IDs, name, risk, confidence, description, solution, references, CWE and WASC IDs, and per instance the URL, method, parameter, attack and evidence. Request and response headers and bodies, and every field not on the list, SHALL be dropped.

#### Scenario: Headers and bodies dropped
- **WHEN** the unit tests reduce a stored ZAP report whose instances carry request and response header and body fields
- **THEN** the output holds none of those fields and equals its golden file

### Requirement: ZAP risk maps onto the shared scale
ZAP risk High SHALL map to `HIGH`, Medium to `MEDIUM` and Low to `LOW`. Informational alerts, and alerts with False Positive confidence, SHALL be `UNKNOWN`. Findings SHALL be gated by `zap-fail-on` (default `HIGH`) and excluded by `zap-exclusions`, whose IDs are ZAP alert references such as `10035-1` or rule IDs such as `90020`.

#### Scenario: Planted fixture breaches the default gate
- **WHEN** the `zap` gate test scans the planted fixture with default inputs
- **THEN** the enforce step's outcome is `failure` and its errors name zap and `zap-fail-on`, after its reports are written

#### Scenario: Excluded rule
- **WHEN** `zap-exclusions` holds `90020` with a date 30 days ahead and the planted fixture is scanned
- **THEN** the command injection finding is reported as excluded and does not breach the gate

#### Scenario: Clean fixture passes a stricter gate
- **WHEN** the clean fixture is scanned with `zap-fail-on: MEDIUM`
- **THEN** the job passes
