# End-to-end tests and evidence

This guide lists what the end-to-end calls, gate tests and action tests in
`.github/workflows/ci.yml` prove, which behaviours are verified offline only,
and the one-off evidence recorded while building the workflow.

## What each test proves

| CI job | Proves |
|---|---|
| Unit tests (`just test-unit`) | All action logic offline: validation, planning, exclusions, gates, every normaliser against stored native reports and golden files, SARIF, rendering, artifacts, comments, installation, image resolution and the Result summary. |
| Action tests | The composite actions fail as they should: a gate breach, a duplicate artifact name in one job, a download whose digest differs from its pin, and an invalid image reference; and a TruffleHog match its verifier rejects passes with no finding under the default `trufflehog-results`; and a ZAP target that exits at start-up (the clean fixture without `AUTH_ENABLED=false`) fails the wait with its exit code long before the 600-second readiness timeout. |
| Gate tests | For each scan, the real scanner on its planted fixture with the default gate makes enforce-gates fail with errors naming the tool and `<scan>-fail-on`, after its reports were written. A reusable workflow call cannot use `continue-on-error`, so this is where the default gates are proven. The TruffleHog entry starts `tests/e2e/verifier.py` (`just start-e2e-verifier`), so the planted match is verified and `CRITICAL`, then `just check-secret-absent` renders the comment body offline and finds the planted value in no staged report, step summary or comment body. |
| E2E planted | `security.yml`, called once per scan on `tests/fixtures/<scan>/planted` with empty gates, reports what `tests/e2e/expectations.json` lists. |
| E2E clean | The same call on `tests/fixtures/<scan>/clean` passes with the default gates. |
| E2E optional planted | `security.yml`, called once per optional scanner (OSV-Scanner, CodeQL, TruffleHog) on `tests/fixtures/<scan>/planted` with every default scan off and an empty gate, reports what `tests/e2e/expectations.json` lists. |
| E2E optional clean | The same call on `tests/fixtures/<scan>/clean` passes with the scanner's default gate. |
| E2E image build | `just build-e2e-images` builds the container fixtures with a default `docker build`, saves each with `docker save` and uploads the tars, recording each image's `.Id`. |
| E2E image planted | `security.yml` scans the planted tar through `image-artifact` with an empty gate. |
| E2E image clean | `security.yml` scans the clean tar through `image-artifact` and passes with the default gate. |
| E2E registry image | `security.yml` scans the registry image pinned in `versions.json` by digest, with no credentials. |
| E2E ZAP build | `just build-e2e-zap-images` builds both ZAP fixtures from the base image pinned in `versions.json` (`--build-arg BASE_IMAGE`) and uploads their `docker save` tars. |
| E2E ZAP planted | `security.yml` runs the planted tar through `image-artifact` with `zap: true`, `zap-container-env: AUTH_ENABLED=false` and an empty gate, and reports a `HIGH` `90020` at `GET /echo` with no ZAP SARIF. |
| E2E attestation on a pull request | On `pull_request` only, `security.yml` with `attest-sbom: true` for the pinned registry image digest: the attestation is skipped with "runs only outside pull requests and the merge queue" and `sbom-attestation-url` is empty. On a push to `main` the call is skipped and `Checks` still passes. |
| E2E ZAP clean | The clean tar, with the same recipe, passes the stricter gate `zap-fail-on: MEDIUM`; this is the companion template's recipe proven on a fixture that mirrors its port and start-up rule. |
| E2E assertions | Every call succeeded and every report holds its expected IDs; a planted report with no findings fails by name; each tar's `.Id` after `docker load` equals the call's `image-id`; no artifact holds a planted secret value; and `just check-e2e-logs` downloads the log of every TruffleHog job of the run and of `Gate tests (trufflehog)`, where the verifier confirms the planted value, through the Actions API and finds the planted TruffleHog value in none. It needs `gate-tests` and `Security`, so every such job has completed. |
| E2E attestation (`e2e-attestation.yml`) | On every push to `main` and on `workflow_dispatch`: the second-call shape (default scans off, `id-token: write` and `attestations: write` on that call only) attests the SBOM of the pinned public `e2e-registry-image` digest without pushing anything, then `just verify-e2e-attestation` runs `gh attestation verify` with this repository's `security.yml` as signer and the CycloneDX predicate type, and compares the stored predicate with the SBOM artifact. |
| Security | This repository passes its own scan with the default gates, with CodeQL (`actions` and `python`, uploading one SARIF with two runs) turned on. |

| Scan | Planted fixture | Expected |
|---|---|---|
| SCA | `pyyaml==5.3` in `requirements.txt`, `lodash` 4.17.15 in `package-lock.json` | `CVE-2020-1747` at the planted `requirements.txt`; fixable High or Critical findings for both packages; every matched package in the published SBOM; the clean SBOM holds only the fixture's own projects. |
| Licences | A dependency licensed `GPL-3.0-only` | A denied `HIGH` finding; the clean fixture's `uv.lock` packages get their licences from PyPI. |
| SAST | Python `subprocess` with `shell=True` on request input, JavaScript `child_process.exec` with a template string, a `print` call matched by the caller rule in `tests/fixtures/sast/rules`, and one line with `# nosemgrep` | `python-subprocess-shell-true` and `js-child-process-exec-dynamic` (default rules) and `fixture-print-call` (caller rule), and no finding on the `nosemgrep` line. |
| Secrets | A randomly generated, non-credential `api_key` value in `settings.py` | Exactly one `generic-api-key` finding, at line 5, after merging the tree and history scans; the value appears in no artifact. |
| IaC | A privileged Deployment with `hostNetwork`, a security group open to SSH, and a Dockerfile `FROM ubuntu:latest` with `USER root` | checkov `CKV_K8S_16`, `CKV_K8S_19` and `CKV_AWS_24`; hadolint `DL3007` and `DL3002` (HIGH); the clean call has nothing HIGH or above. |
| Workflow lint | A workflow under the fixture's `.github/workflows/` with template injection, an undefined context property, an unpinned action and no permissions | zizmor `template-injection` (HIGH) and actionlint `expression` under the planted fixture; the clean call lints its one workflow and passes. |
| Container scan | An image from scratch carrying PyYAML 5.3 metadata | A Critical `CVE-2020-1747` with a fixed version; `.Id` after `docker load` equals `image-id`; `image-counts.critical` at least 1 with a `fixable` part; the registry call returns a `sha256:` `image-digest`. |
| CodeQL | A Flask route that passes `request.args` to `subprocess.run(..., shell=True)` in `app.py`; Flask is never installed | `py/command-line-injection` as `CRITICAL` (security severity 9.8) at `tests/fixtures/codeql/planted/app.py`; the clean route, with an allow-listed argument list and no shell, has no finding. |
| TruffleHog | `OSW_FIXTURE_TOKEN=oswfixture_<32 hex>` in `settings.env`, a fake token generated once that only the fixture detector `OswFixtureToken` matches | The e2e call (full history, `verified,unknown`, an unreachable verifier) reports at least one unknown `HIGH` finding, all with one `TH-` fingerprint and all under `tests/fixtures/trufflehog/planted/`, and uploads no `native.json`; the gate test (a local verifier answering 200) reports it verified and `CRITICAL`; the value appears in no artifact, log, summary or comment. |
| ZAP API scan | A standard-library HTTP server on `0.0.0.0:8080` whose `GET /echo` passes its `msg` parameter to a shell, with an OpenAPI 3.1.0 document at `/openapi.json`, running as UID 65534 and exiting with code 3 unless `AUTH_ENABLED=false` | Rule `90020` (Remote OS Command Injection) as `HIGH` at endpoint `GET /echo`, no SARIF artifact; the clean server (JSON replies, no shell, `nosniff` and `no-store`) raises no Medium or High alert. |
| OSV-Scanner | `jinja2==2.10` in `requirements.txt`, and `event-stream` 3.3.6 with `flatmap-stream` 0.1.1 as lockfile entries only in `package-lock.json` | `MAL-2025-20690` as `CRITICAL` with a `Malicious package:` title, and `PYSEC-2019-217` (with `GHSA-462w-v97r-4m45`) as `HIGH` for `jinja2` 2.10; the default gate `HIGH\|fixed` is breached; the clean `six==1.17.0` has no finding. |

## Scheduled self-scan

`scheduled-security.yml` runs weekly and on `workflow_dispatch` with
`scorecard: true`, `secrets-history: full` and `upload-sarif: true`. A
`workflow_dispatch` workflow can only be dispatched once it is on the default
branch, so its first manual run is recorded here after this pull request
merges.

Before merge, the Scorecard job was proven once by a temporary commit that set
`scorecard: true` on the self-scan, reverted in the next commit: in run
[46577224152](https://github.com/u-ways/oss-security-workflows/actions/runs/46577224152)
`Security / Scorecard` and `Security / Result` passed and `scorecard.scan.json`
listed the 15 checks below 10 (4 HIGH, 3 MEDIUM, 8 LOW, including the 5
inconclusive ones, which were LOW then and are UNKNOWN now) with the default
report-only gate.

## Verified offline only

Some behaviours cannot run live here: the repositories are public, the build
may not touch GHCR packages, there is no self-hosted runner, the build cannot
open pull requests from forks, and a personal repository has no merge queue.
Each is proven by a unit test with stored answers or stubs instead:

| Behaviour | Proven by |
|---|---|
| Private GHCR pulls | A stubbed syft: the credentials it is given, and the 401 and 403 hints. |
| An unavailable dependency graph | The stored 403 answer of the compare API. |
| Unavailable Code Scanning | The publish step with the SARIF upload outcome stubbed as `failure`. |
| Comment 403s on pull requests from forks | A stubbed `gh` that answers 403. |
| Inconclusive Scorecard checks | A stored Scorecard output with a check at -1. |
| Merge-queue planning | The plan with a synthetic `merge_group` event. |
| Fork pull request heads on `pull_request_target` | A temporary clone with a stubbed fetch of `pull/<number>/head`. |
| Self-hosted labels | A static check of the shared `runs-on` expression. |

Dependency review and Scorecard are proven at unit level: only a pull request
that really adds a vulnerable lockfile entry produces a dependency graph diff,
and each Scorecard run re-scores this repository against the GitHub API.

## Dependency review of the implementation pull request

The implementation pull request (#2) adds the planted SCA lockfiles, so its
self-scan was expected to show their advisories excluded by path. It did not:
in run
[46575997495](https://github.com/u-ways/oss-security-workflows/actions/runs/46575997495)
the dependency graph compare API between the pull request's base
(`92c29d8`) and head listed one added dependency, `actions/checkout` at
`3d3c42e` in `.github/workflows/security.yml`, with no advisories, and none of
the manifests under `tests/fixtures/`. `dependency-review.scan.json` therefore
holds no findings and the gate passed. GitHub's dependency graph did index a
`requirements.txt` outside `tests/` during spike S3 (`pyyaml` 5.3 with two
critical advisories), and its documentation does not say why the fixtures are
left out. Dependency review stays proven at unit level, against stored compare
answers.

## Dependabot alerts from the fixtures

Should the dependency graph index the planted lockfiles, they would raise
Dependabot alerts in this repository. Dependabot security updates stay off
(Renovate owns updates and ignores test data), any alert from `tests/fixtures/`
is dismissed as test-only, and the self-scan excludes the fixtures by path.

The OSV-Scanner fixtures add two such lockfiles. Expected alerts, if GitHub
indexes them: `jinja2` 2.10 (`GHSA-462w-v97r-4m45` and the other Jinja2
advisories) from `tests/fixtures/osv-scanner/planted/requirements.txt`, and
`event-stream` 3.3.6 and `flatmap-stream` 0.1.1 (`GHSA-mh6f-8j2x-4483`,
`GHSA-9x64-5r7x-2q53`) from `tests/fixtures/osv-scanner/planted/package-lock.json`.
Each is dismissed as test-only. The fixtures never install anything: the
malicious package is a lockfile entry with no `node_modules` tree.

## Spike evidence (2026-12-01)

The spikes ran on the throwaway branch `spike/add-security-workflow`, since
deleted, on `ubuntu-26.04` (image `20261122.9.1`, Docker 29.4.2).

### S1: actions resolve at the workflow's own commit

Recorded in [ADR 001](adr/001-compose-actions-from-the-workflows-own-commit.md).

### S2: scanner flags and outputs

Every pinned tool ran on the draft fixtures with the commands in each action's
header; the native outputs are in `tests/samples/<tool>/`. Findings that shaped
the actions:

- Opengrep 2.0.0 scans nothing under `tests/` unless the repository root has a
  `.semgrepignore`; with one, the planted fixture's findings appear. Without
  `--no-rewrite-rule-ids` a rule ID becomes
  `github.actions.opengrep.rules.python.python-subprocess-shell-true`; with it,
  the bare ID. `metadata.security-severity` is copied into the SARIF rule's
  `properties`. A `nosemgrep` line is absent from the JSON report and present in
  the SARIF with an `inSource` suppression. `--exclude=/<path>` anchors at the
  project root.
- syft 1.57.2 records locations relative to its scan root with a leading `/`
  and lists the lockfiles' own projects (the npm root package and the uv
  virtual project) as packages, so an SBOM of a project without dependencies
  is not empty.
- gitleaks 8.30.1 fingerprints are `<file>:<rule>:<line>` in `dir` mode and
  `<commit>:<file>:<rule>:<line>` in `git` mode; `--redact` replaces the value
  in `Secret` and `Match`.
- checkov 3.4.5's binary, run from the working directory with `-d .`, reports
  JSON paths as `/main.tf` and SARIF URIs as `main.tf`. Traced with `strace`,
  it made no outbound connection with `--skip-download` and contacted the
  vendor platform without it. The image fallback
  (`bridgecrew/checkov:3.4.6` by digest, `--network none`) produced the same
  frameworks' results.
- zizmor 1.33.1 on a sub-directory root collected that directory's
  `.github/workflows/`; on the git root it collected only this repository's
  workflows and actions.

### S3: GitHub behaviours

| Question | Answer |
|---|---|
| `upload-artifact` v7.0.2, `archive: false`, `overwrite: false`, same name from two jobs | Both uploads succeeded; the run held two artifacts with one name. |
| The same on a re-run (attempt 2) | Succeeded again; the earlier attempt's artifacts have `created_at` before the attempt's `run_started_at`. |
| `download-artifact` v8.0.2, `pattern` with `merge-multiple` | Downloads unarchived artifacts as plain files; of two artifacts with one name, one file is kept. |
| SARIF with `suppressions` | Uploaded; the suppressed result became an open alert. |
| SARIF with an image path (`usr/lib/…`) | Uploaded; the alert shows that path. |
| Dependency graph compare API | `403 Forbidden` while the dependency graph was off; with it on, it listed `pyyaml` 5.3 as added with two critical advisories. Branch names with `/` in `base...head` return 404, so the action uses commit SHAs. |
| Push protection against the planted `generic-api-key` value | The push was accepted (push protection covers provider patterns only). |
| syft reading a public `ghcr.io` image with a job token lacking `packages: read` | Succeeded, with the token and anonymously. |
| Image store on `ubuntu-26.04` | containerd (`io.containerd.snapshotter.v1`). |
| `.Id` of a default `docker build` | The digest of the OCI image index that `index.json` names (the build attaches an attestation manifest). |
| `.Id` of a `--provenance=false --sbom=false` build | The digest of the single image manifest that `index.json` names. |
| `.Id` after `docker load` of each tar on a second runner | Equal to the build-time `.Id` in both cases. |

A classic-store tar (Docker 29.10.1 with the containerd snapshotter off) also
has an `index.json` naming a manifest, but its `.Id` is the config digest; it
carries the legacy `repositories` file, which containerd-store tars do not.
The stored metadata for every layout is in `tests/samples/resolve-image/`.

### S4: moving a tag with the job token

Recorded in [ADR 010](adr/010-move-the-floating-major-tag-with-the-owners-credentials.md).
