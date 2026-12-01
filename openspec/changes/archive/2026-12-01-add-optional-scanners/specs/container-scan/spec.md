## ADDED Requirements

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
