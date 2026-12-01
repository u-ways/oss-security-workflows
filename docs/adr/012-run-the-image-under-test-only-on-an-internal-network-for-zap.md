# ADR 012: Run the image under test only on an internal network for ZAP

| Status | Date | Deciders |
|---|---|---|
| Accepted | 2026-12-01 | u-ways |

## Problem Statement

Callers want a test of the running API, not only of its source: a dynamic
scan finds injection that static tools miss. A dynamic scan must run the
caller's image. That departs from two accepted decisions: ADR 008 reads images
without loading them into the Docker daemon, and ADR 009 never runs repository
code. Running an untrusted image on a runner that holds the job token, and
possibly an OIDC grant, needs a boundary that does not depend on the image
behaving.

## Decision

- The optional `zap` job, off by default, loads the image named by `image` or
  `image-artifact` into the daemon and runs one container from it. Registry
  credentials are used only in the pull step, through a temporary
  `DOCKER_CONFIG` that is deleted before the container starts.
- The container runs on a Docker network created with `--internal`, publishes
  no port, drops all capabilities, sets `no-new-privileges`, and is limited to
  512 processes and 2 GiB of memory. Its environment is its image's plus the
  validated `zap-container-env` lines only: no runner variable, token or OIDC
  request URL reaches it. Names carry the run ID, attempt and slug, and an
  always-run step removes the container and the network.
- A waiter from the pinned ZAP image polls the OpenAPI document on the same
  network; the host loop fails at once, with the exit code and the last 100
  log lines, when the target stops. The waiter and the ZAP scanner parse the
  target's answers, so they also drop all capabilities, set
  `no-new-privileges` and run with process and memory limits; the scanner
  runs under a name the always-run step removes. The target's log and ZAP's
  log are printed with workflow commands stopped under a random token.
- ZAP (`ghcr.io/zaproxy/zaproxy` 2.17.0, pinned by digest) runs an Automation
  Framework plan rendered from validated values, with `-silent`, on the same
  internal network: import the document, passive scan, the `API-Minimal`
  active scan capped by `zap-max-minutes`, and a JSON report that is reduced
  to an allow-list of fields before upload. ZAP sends no credentials.

This ADR is an opt-in exception to ADR 008 and ADR 009, which stay accepted
for every other job.

Evidence (spike 1.5, 2026-12-01): on an `--internal` network with these
limits, rule `90020` fired High at `GET /echo` on the planted fixture, the
clean fixture raised no alert, ZAP imported the companion template's OpenAPI
3.1.0 document, and the host loop saw a target that exited with code 3.

## Reasons

| Alternative | Why not chosen |
|---|---|
| Publish the target's port and scan `localhost` | Puts the container on the host's network path, with internet access. |
| `zaproxy/action-api-scan` | A vendor wrapper that opens issues and has its own gate. |
| An authenticated scan with a header from a secret | ZAP's reports write request headers and rule 10105 decodes Basic credentials, and the companion template cannot validate tokens on an internal network. |
| ZAP's SARIF report | It writes every request header and response body per result, and its locations are URLs, not files. |

## Consequences

- An app that needs a database or other services to start cannot be scanned;
  `zap-container-env` can select an in-memory or stub mode.
- Endpoints behind authentication are reached only when the caller turns
  authentication off in the container, as the template recipe
  `AUTH_ENABLED=false` does.
- The active scan changes state only in the throwaway container.
- A job without a `permissions` block inherits `id-token: write` when the caller
  grants it; the target never sees it, and the guide recommends a separate
  attestation call.

## Related documents

- `.github/actions/zap/`, `docs/OPTIONAL_SCANNERS.md`.
- [ADR 008](008-scan-one-image-per-call.md),
  [ADR 009](009-scan-lockfiles-only-and-never-run-repository-code.md).
- ZAP Automation Framework: https://www.zaproxy.org/docs/automate/automation-framework/
