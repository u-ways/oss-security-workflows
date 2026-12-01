# Tasks

Each task ends with `just check` green and the test named in it added or updated. Each task that
adds an input, output or permission to `security.yml` also adds its README rows in the same
commit, so `docs.bats` never goes red between tasks.

Run the spikes (1.2 to 1.6) either locally with the pinned binaries and images (installed with
`.github/actions/lib/install-tool.sh` into `.tools/bin`), or on the throwaway branch
`spike/add-optional-scanners` with temporary workflows triggered by
`on: push: branches: [spike/add-optional-scanners]`. `workflow_dispatch` cannot be used there,
because it only fires for workflow files on the default branch, and a push is outside a pull
request, so `actions/attest` runs. Delete those workflows before the implementation PR leaves
draft. Record each spike's outcome in `design.md` in the same commit: the decision it confirms, or
the fallback taken. Store captured outputs under `tests/samples/<tool>/`, with fake secrets only
(`oswsample_` values for TruffleHog).

## 1. Spikes and base reconciliation

- [x] 1.1 Re-check every base name in this change's design Context against the archived `add-security-workflow` and the code on `main`. Steps:
  1. Check whether the base took its D1 fallback (`@main` action references instead of the same-commit checkout); if so, wire the five new actions the same way. Check the `plan-scans` outputs, the `versions.json` schema, `install-tool.sh` handlers (bare binary, custom `install`), `report-findings` inputs, `lib/*.jq`, the `syft` credential choice, the gitleaks range logic (including its `pull_request_target` head fetch), `summarise-result`, the comment renderer (and whether it has a dry-run mode), the `Checks` rule, the `ci.yml` job names, the `gate-tests` matrix and `just assert-gate-failure`, the `e2e-assert` download patterns, the `expectations.json` format, and the thresholds of the base `lib/cvss.jq`.
  2. Compare each MODIFIED requirement in `specs/reporting/spec.md` with the archived base text and carry over any base edit made since this change was written.
  3. Update `design.md`, this file and the deltas where a name or text differs.

  Verify with `openspec validate add-optional-scanners --strict --no-interactive` (no INFO about a missing target spec once the base is archived) and `just check`.
- [x] 1.2 Spike OSV-Scanner v2.7.1. Run the D4 command on scratch copies of the planned OSV fixtures. Confirm:
  - the JSON shape (`groups[].ids`, `aliases`, `max_severity`)
  - `MAL-2025-20690` for `flatmap-stream` `0.1.1`
  - exit codes 0, 1 and 128
  - that an empty `--config` file stops a planted `osv-scanner.toml` from ignoring `GHSA-462w-v97r-4m45` (store this run as a sample for task 3.4)
  - that `--no-resolve` keeps a `pom.xml` to its declared dependencies

  Fallbacks: a TOML file holding only a comment, if an empty file is rejected. If a flag behaves differently, record it and adjust D4 and the `sca` delta before task 3.4.
- [x] 1.3 Spike CodeQL 2.27.6 on an `ubuntu-26.04` GitHub-hosted runner. Confirm:
  - `tar --zstd` extracts the pinned bundle, and `codeql version --format=terse` prints `2.27.6` when run through the D6 wrapper in a bin directory
  - `database create --build-mode=none --source-root=<workspace>` works per language for `python` and `actions`, and `paths` and `paths-ignore` in the config restrict extraction for both
  - the SARIF URIs are relative to the repository root
  - the exit code when a listed language has no source files (32 expected)
  - no repository code runs for any accepted language: scratch sources with a `Makefile`, `setup.py`, `package.json` `preinstall` script and `Rakefile` that would each create a marker file leave no marker after `database create`
  - the D6 suite names resolve
  - one `upload-sarif` call without `category` accepts a merged two-run SARIF with distinct `automationDetails.id`
  - the time for the full and per-language bundles

  Fallbacks: the `.tar.gz` bundle if `zstd` is missing; a symlink-free `GITHUB_PATH` entry if the wrapper fails; one upload per language if the merged file is rejected (the artifact stays merged); if `paths` or `paths-ignore` do not restrict a language's extraction, have `normalise.jq` drop that language's results outside `working-directory`, rely on the `report-findings` path filter for `exclude-paths`, and record that in D6; drop any language that leaves a marker, and record why in D6.
- [x] 1.4 Spike TruffleHog v3.100.1 with a scratch custom detector. Confirm:
  - a local endpoint answering `200` gives `Verified: true`, one answering `403` gives an unverified result that `--results=verified` drops, and a closed port gives a non-empty `VerificationError`
  - a custom detector's JSON has `DetectorName` `CustomRegex` and its configured name in `ExtraData.name`, and which raw fields are empty
  - `--log-level=0` stderr holds no raw value
  - `--include-paths` and `--exclude-paths` work with `git file://` and `filesystem`
  - `--since-commit` and `--branch` with full hashes work on a pull request's merge-commit checkout, and what `<sha>^` does (expected: not resolved)
  - fetching `pull/<number>/head` of an open pull request without checking it out lets the range scan that head

  Fallbacks: `--log-level=-1` if stderr leaks; check out `pull_request.head.sha` explicitly if the merge checkout breaks the range.
- [x] 1.5 Spike ZAP 2.17.0 (the D14 digest) by running the D9 flow by hand against scratch planted and clean fixture images built from the pinned base image. Confirm:
  - the image reports ZAP 2.17.0 and imports an OpenAPI `3.1.0` document generated by FastAPI, such as the companion template's committed `docs/api/openapi.json`
  - the `openapi`, `activeScan` (`policy: API-Minimal`) and `report` jobs run under `-cmd -silent -autorun` on an `--internal` network
  - the exit codes
  - rule `90020` fires High on the planted app
  - the clean app raises no Medium or High alert
  - the waiter runs from the ZAP image, and the host loop sees a target that exits at start-up
  - `--pids-limit 512 --memory 2g` leave both fixtures and ZAP's scan working
  - the field names in `zap.json`, for the `reduce.jq` allow-list

  Fallbacks: packaged `zap-api-scan.py -J` if the AF plan fails; clean e2e gate at `HIGH` if a Medium passive alert cannot be avoided; ZAP 2.17.1 once it is 7 days old (2026-12-06) if 2.17.0 cannot import OpenAPI 3.1.
- [x] 1.6 Spike attestation on the throwaway branch without pushing any image. Steps:
  1. From a push-triggered spike workflow, call a reusable workflow that runs syft on the pinned public `python:3.14.10-slim` index digest and `actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6` with that digest, `push-to-registry: false`, `create-storage-record: false` and the CycloneDX 1.6 `sbom-path`, granting only `id-token: write`, `attestations: write` and `contents: read`.
  2. Find the exact `gh attestation verify oci://…` flags that succeed (`--repo`, `--signer-workflow`, `--predicate-type`).
  3. Confirm the stored predicate is JSON-equal to the SBOM file.

  Record the outcome in D10. Nothing is pushed, so nothing needs deleting.

## 2. Shared plan, gate, report and result extensions

- [x] 2.1 Confirm that the base `.github/actions/lib/cvss.jq` gives the D11 levels for OSV-Scanner's `max_severity` and CodeQL's `security-severity` strings, adding any missing case to `tests/unit/cvss.bats` without changing the helper. Verify with bats cases for `10.0`, `9.0`, `8.99`, `7.0`, `4.0`, `0.1`, `0`, `9.8` and an empty string.
- [x] 2.2 Make `lib/gate.jq` count a finding whose title starts `Malicious package: ` as blocking even under `|fixed`. Verify with a bats case on a findings document holding one unfixable malicious finding gated by `HIGH|fixed`.
- [x] 2.3 Add the `sarif-category-from-runs` input to `report-findings`, which drops `category` from the upload step. Verify with the `action.yml` static test and a bats case for the staging script.
- [x] 2.4 Move the registry credential choice from the `syft` action into `.github/actions/lib/registry-auth.sh`, with no behaviour change. Verify with the existing `syft` bats cases and new `registry-auth` cases (both secrets, one secret, `ghcr.io` token, anonymous).
- [x] 2.5 Move the base gitleaks range logic into `.github/actions/lib/history-range.sh` per D8, with no behaviour change for gitleaks (pull request and `pull_request_target` ranges, the `git cat-file -e` head check, the `pull/<number>/head` fetch without checkout and its full-history fallback, and the merge-base rule for a missing `before`), and add full-hash output with parents from `git rev-parse`. Verify with the existing gitleaks range bats cases unchanged, plus new cases for full hashes on a new branch, a root commit, a missing `before`, and a fetched `pull_request_target` head.
- [x] 2.6 Teach `lib/render.jq` and `lib/paths.sh` the `location.endpoint` form: shown as text, never linked, never path-matched. Verify with bats cases for an endpoint finding under `exclude-paths: echo` in the summary and comment renderers.
- [x] 2.7 Extend `plan-scans.sh` with the five optional jobs in `run` and `reasons` (turned off, merge queue, public-only for `codeql`, and the new attestation reason that beats the merge-queue reason), and add that reason to `docs/REPORTING.md`. Extend `summarise-result.sh` with the labels "OSV-Scanner", "CodeQL", "TruffleHog", "ZAP API scan" and "SBOM attestation", and the `detail` output of `attest-sbom`. Verify with bats cases over synthetic event contexts for each reason, the base reasons-documented test, and `summarise-result` cases for success, failure, cancelled, planned-but-skipped, each skip reason, and both attestation detail forms.
- [x] 2.8 Change the `Checks` rule in `ci.yml` to fail when any needed job failed or was cancelled, and accept `success` and `skipped`. Verify with a bats case over stored `needs` objects (skipped passes; failure and cancelled fail) and the `Checks` job on the PR.
- [x] 2.9 Extend `scripts/versions.sh`: `verify` measures each image pin's age from the `created` date of the pinned digest's linux/amd64 image as well as its release, and `check` fails on a digest in any `tests/fixtures/**/Dockerfile`. Verify with bats cases using stubbed registry answers (an old release with a two-day-old image fails, naming the image and date) and a planted fixture Dockerfile.

## 3. OSV-Scanner

- [x] 3.1 Add the `osv-scanner` entry from D14 to `versions.json`, installed by the base bare-binary handler of `install-tool.sh`. Verify with `just verify-versions`, `just check-versions` and an `install-tool` bats case.
- [x] 3.2 Add `tests/fixtures/osv-scanner/{planted,clean}/` per D15, and note the expected Dependabot alerts in `docs/E2E_TESTS.md`. Create the fixture-layout unit test with `osv-scanner` as the only optional scan in its list. Verify with that test and a local run of the 1.2 command on both fixtures.
- [x] 3.3 Add plan validation for `osv-scanner-fail-on` (with `|fixed`, and the updated list in the `|fixed` error) and `osv-scanner-exclusions`. Verify with bats cases for `MEDIUM|fixed`, `SEVERE`, `sast-fail-on: HIGH|fixed` naming all three inputs, and a malformed exclusion line.
- [x] 3.4 Write `.github/actions/osv-scanner/normalise.jq` per D4. Verify with golden tests over the stored 1.2 outputs in `tests/samples/osv-scanner/`, covering the `MAL-` title and severity, the CVSS and database fallbacks, `fixable` and `fixed_in`, alias merging, and the `osv-scanner.toml` sample whose ignored finding stays active.
- [x] 3.5 Write `.github/actions/osv-scanner/action.yml`, `osv-scanner.sh` and `merge-exclusions.sh`. They install, write the empty config, scan, map exit codes (0, 1, 128, other), note ignored `osv-scanner.toml` files, normalise, and pass the merged exclusions to `report-findings`. Verify with:
  - bats for each exit code using a stub binary that records argv, asserting `--no-resolve`, `--no-call-analysis=all` and `--config` naming an empty file outside the workspace
  - bats for the exclusion merge: the same ID in both inputs gives one line from `osv-scanner-exclusions`, tagged with its source input, and no duplicate error
  - the `action.yml` static test
- [x] 3.6 Wire the `osv-scanner` job, its three inputs and the `result` need into `security.yml`, and add the README Reference rows for the three inputs and the `AGENTS.md` inventory row. Verify with `static-workflows.bats` (permissions, descriptions, naming, pins, timeouts) and `docs.bats` (description drift).
- [x] 3.7 Add the shared e2e inputs from D15, the `osv-scanner` entries to `e2e-optional-planted`, `e2e-optional-clean`, `expectations.json` and the `gate-tests` matrix (with its expected tool in `just assert-gate-failure`), both e2e jobs to `Checks`, and their rows to `docs/E2E_TESTS.md`. Verify on the PR that `e2e-assert` finds `MAL-2025-20690` and the `jinja2` finding, and that the `osv-scanner` gate test sees the enforce step fail naming osv-scanner and `osv-scanner-fail-on`.
- [x] 3.8 Add a README "Optional scanners" section and `docs/OPTIONAL_SCANNERS.md` with its overview and OSV-Scanner section. Verify with `docs.bats`.

## 4. CodeQL

- [x] 4.1 Add the `codeql-bundle` entry from D14 (or the 1.3 fallback asset), the `install: codeql-bundle` handler with its `exec` wrapper, and the Renovate `extractVersion` for its tag. Verify with `just verify-versions`, `just check-versions`, an `install-tool` bats case using a stub archive (the wrapper runs the extracted launcher by its real path), and the Renovate config check.
- [x] 4.2 Add plan validation for `codeql-languages`, `codeql-query-suite`, `codeql-fail-on` and `codeql-exclusions`, and the licence check against `.github/actions/plan-scans/osi-licences.txt` (D7). Verify with bats cases for:
  - `python,go` (needs a build), `java-kotlin`, `csharp` and `rust` (run build tooling), and an unknown language
  - an unknown suite, `HIGH|fixed`, and an exclusion containing `/`
  - a stubbed `gh` answering `MIT`, `CC0-1.0`, `NOASSERTION` and no licence
  - `osi-licences.txt` equal to the list in D7
- [x] 4.3 Write `.github/actions/codeql/languages.sh` per D6 (tracked files under `working-directory`, minus `exclude-paths`, by extension). Verify with bats over scratch git repositories: Python plus Go, JavaScript only under an excluded prefix, Java only (skipped with a warning), and no accepted language.
- [x] 4.4 Add `tests/fixtures/codeql/{planted,clean}/app.py` per D15, and add `codeql` to the fixture-layout test. Verify with that test and a local analysis using the 1.3 bundle that finds `py/command-line-injection` only in the planted fixture.
- [x] 4.5 Write `codeql.sh` (config with `paths` and `paths-ignore`, one database per language from the repository root, the no-source skip, per-language analysis, `jq -s` merge) and `normalise.jq` (security-severity lookup across `driver` and `extensions`, `Code quality:` titles). Verify with:
  - a bats case rendering the config for `working-directory: services/api` and `exclude-paths: services/api/tests`, which holds `paths: [services/api]` and `paths-ignore` entries for `services/api/tests/**` and `.oss-security-workflows/**`
  - a bats case with a stub `codeql` that exits 32 for one of two languages
  - golden tests over the stored 1.3 SARIF in `tests/samples/codeql/`, including a repository-relative planted path and a quality-only result that does not gate
- [x] 4.6 Write `.github/actions/codeql/action.yml`. Wire the `codeql` job, its five inputs and the `result` need into `security.yml`, with `sarif-category-from-runs: true`, and add the README Reference rows and the `AGENTS.md` row. Verify with the `action.yml`, `static-workflows.bats` and `docs.bats` tests.
- [x] 4.7 Add the `codeql` e2e matrix entries, expectations (including the planted path `tests/fixtures/codeql/planted/app.py`), the `codeql` `gate-tests` entry and the `docs/E2E_TESTS.md` rows. Turn on `codeql` with `codeql-languages: actions,python` in the self-scan (D16). Verify on the PR that the planted report holds the `CRITICAL` result at that path, that the clean call passes, and that `Security / Result` shows CodeQL passed.
- [x] 4.8 Add the CodeQL section of `docs/OPTIONAL_SCANNERS.md` (terms and the OSI list, accepted and rejected languages, default setup), the FAQ entry on private repositories and rejected languages, and the ADR "Run CodeQL from the pinned CLI bundle" at the next free number (011 if the base ends at 010) with its index row. Verify with `docs.bats`.

## 5. TruffleHog

- [x] 5.1 Add the `trufflehog` entry from D14 to `versions.json`. Verify with `just verify-versions`, `just check-versions` and an `install-tool` bats case.
- [x] 5.2 Add plan validation for `trufflehog-results`, `trufflehog-config`, `trufflehog-fail-on` and `trufflehog-exclusions`. Verify with bats cases for `verified,unverified`, `../x.yaml` and a `TH-` exclusion.
- [x] 5.3 Write `.github/actions/trufflehog/range.sh`, which turns the `history-range.sh` output into TruffleHog flags per the D8 table, with the include-paths and exclude-paths files. Verify with bats cases for each row and for a `working-directory` other than `.`.
- [x] 5.4 Write `redact.sh`: allow-list projection, the custom detector name from `ExtraData.name` for `CustomRegex`, the fingerprint from `DetectorName` and `RawV2` or `Raw`, mode-0600 files under one `EXIT` trap, and the log guard with its length and empty-line filter. Verify with bats over the stored 1.4 JSONL. The tests assert that:
  - no fake raw value appears in any output
  - fingerprints stay stable across files and do not change when the custom detector is renamed
  - a custom finding's `rule` and title name the configured detector
  - an empty `RawV2` and a multi-line PEM value do not trip the guard on a clean log
  - a planted leak in the log fails the step
- [x] 5.5 Add the TruffleHog fixtures, the three detector files, `tests/e2e/verifier.py` (`/verify` 200, `/reject` 403) per D15, with the fixture token generated once with `openssl rand -hex 16`. Add `trufflehog` to the fixture-layout test, and a unit test that searches `tests/samples/` with the fixture pattern. Verify with both tests and the self-scan staying green.
- [x] 5.6 Write `.github/actions/trufflehog/action.yml` (config file check, install, range, scan, redact). Wire the `trufflehog` job (checkout with `fetch-depth: 0`), its five inputs and the `result` need into `security.yml`, and add the README Reference rows and the `AGENTS.md` row. Verify with the `action.yml` test (no `native.json` staged), `static-workflows.bats` and `docs.bats`.
- [x] 5.7 Add the `trufflehog` e2e matrix entries (each leg's `working-directory` is its own fixture directory) and expectations (at least one finding, one `TH-` fingerprint, all under `planted/`). Change `e2e-assert` to download `*.scan.e2e-*`, grant it `actions: read`, and add `tests/e2e/check-logs.sh` with the `check-e2e-logs` recipe that `e2e-assert` runs (D15). Add the `start-e2e-verifier` recipe, the `trufflehog` `gate-tests` entry with `verifier.py` (verified run, offline comment body), the action test for the rejected run with no finding, the `docs/E2E_TESTS.md` rows, and turn on `trufflehog` in the self-scan and in `scheduled-security.yml`. Verify on the PR that the assertions pass, including that the planted value is absent from every downloaded artifact and every TruffleHog job log, and from the gate test's step summary, staged files and comment body.
- [x] 5.8 Add the TruffleHog section of `docs/OPTIONAL_SCANNERS.md` (verification sends secrets to their issuer, revoke rather than delete, fingerprint exclusions, the shared `secrets-history` and why `changes` reads commits only, the AGPL-3.0 note), and the FAQ entry. Verify with `docs.bats`.

## 6. ZAP API scan

- [x] 6.1 Add the `zap` and `e2e-zap-base` image entries from D14 to `versions.json`. Verify with `just verify-versions` (including the image-age rule from 2.9), `just check-versions`, and a bats case showing that the action reads the ZAP image only from `versions.json`.
- [x] 6.2 Add plan validation for every `zap-*` input, `zap` without an image, and the `zap-max-minutes` budget. Verify with bats cases for each D3 ZAP rule, including `zap-fail-on: CRITICAL`, a `GITHUB_TOKEN=x` environment line, port `0`, and `zap-max-minutes: 15` with the default timeout.
- [x] 6.3 Write `.github/actions/zap/acquire.sh`, `container.sh` (`start`, `wait`, `stop`) and `wait.py`. Verify with bats using `docker` and `gh` stubs that record argv. Assert:
  - a temporary `DOCKER_CONFIG` that is deleted before `start`, and nothing under `~/.docker`
  - `--internal`, `--cap-drop ALL`, `no-new-privileges`, `--pids-limit 512` and `--memory 2g`
  - container and network names holding the run ID, attempt and slug
  - an env file holding only validated lines, and no `-p` or `--publish`
  - an early failure, with the exit code, the log tail and the `0.0.0.0` and capabilities hint, when the stubbed target stops
  - `stop` after a failed scan
- [x] 6.4 Write `plan.template.yaml`, its renderer in `scan.sh`, `reduce.jq` and `normalise.jq`. Verify with:
  - a golden test of the plan rendered with `zap-max-minutes: 2`, whose `maxScanDurationInMins` is `2`
  - a golden test of `reduce.jq` over the stored 1.5 `zap.json` with added request and response header and body fields, `otherinfo` and `sequences`, none of which survive
  - golden tests of `normalise.jq` covering risk mapping, false positives, `location.endpoint` without host or query, and `alertRef` or `pluginid` exclusion matching
- [x] 6.5 Add `tests/fixtures/zap/{planted,clean}/` per D15 (`ARG BASE_IMAGE`, `0.0.0.0:8080`, OpenAPI `3.1.0`, exit code 3 unless `AUTH_ENABLED=false`, `USER 65534`), and add `zap` to the fixture-layout test. Verify with that test, `just check-versions`, and by building both images locally with the `versions.json` base image and running the 1.5 flow against them.
- [x] 6.6 Write `.github/actions/zap/action.yml` with an always-run stop step. Wire the `zap` job (after `resolve-image`, no permissions block, zizmor ignore with reason), its eight inputs and the `result` need into `security.yml`, and add the README Reference rows, the README Permissions row for `packages: read`, and the `AGENTS.md` row. Verify with the `action.yml` test, `static-workflows.bats` (including that the declared secrets are still exactly the base three) and `docs.bats`.
- [x] 6.7 Add the `build-e2e-zap-images` recipe and `e2e-zap-build`, `e2e-zap-planted` and `e2e-zap-clean` with the shared e2e inputs and `zap-container-env: AUTH_ENABLED=false`, their expectations (a `HIGH` `90020` finding at `GET /echo`, no ZAP SARIF), the `zap` `gate-tests` entry (planted gate breach, from the `e2e-zap-build` tar) and the ZAP action test (clean fixture without the env line fails early). Add the new jobs to `Checks` and `docs/E2E_TESTS.md`. Verify on the PR that the planted report holds the finding, the clean call passes, the gate test's errors name zap and `zap-fail-on`, and the early-exit action test sees the exit-code message.
- [x] 6.8 Add the ZAP section of `docs/OPTIONAL_SCANNERS.md` (isolation model, the companion template recipe, no credentials, `zap-container-env` is not secret, binding to `0.0.0.0`, dropped capabilities, the time budget, the active-scan warning), the FAQ entry, and the ADR "Run the image under test only on an internal network for ZAP" at the next free number with its index row. Verify with `docs.bats`.

## 7. SBOM attestation

- [x] 7.1 Add plan validation for `attest-sbom` without `image`, with a tag-only `image`, and with `image-artifact`. Verify with bats cases for all three errors.
- [x] 7.2 Write `.github/actions/attest-sbom/preflight.sh` (empty SBOM artifact output, OIDC check, private-repository warning), `check-sbom.sh` (16 MiB, the CycloneDX and SPDX fields from D10), `summary.sh` and `detail.sh`. Verify with bats for each failure message (including an empty artifact output before any download and a CycloneDX file without `serialNumber`), for a 17 MB file, for the summary's verify command, and for each `detail` form.
- [x] 7.3 Write `.github/actions/attest-sbom/action.yml` with `actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2`, `push-to-registry: false`, `create-storage-record: false` and the failure hint. Wire the `attest-sbom` job (no permissions block, `needs: [plan, container-scan]`, the D10 `if:`), the input, both outputs and the `result` need into `security.yml`. Add the README Reference rows, the README Permissions rows for `id-token: write` and `attestations: write` with the inheritance note, and the `AGENTS.md` row. Verify with the `action.yml` test, `static-workflows.bats` (including that the job's `if:` does not refer to `needs.container-scan.result`) and `docs.bats`.
- [x] 7.4 Add `e2e-attest-pr` (`if: github.event_name == 'pull_request'`) with its expectation read on `pull_request` only, the `verify-e2e-attestation` recipe, and `.github/workflows/e2e-attestation.yml` per D15 (the pinned `e2e-registry-image` digest, nothing pushed) with a temporary `push: branches: [<implementation branch>]` trigger. Add the `docs/E2E_TESTS.md` rows. Verify on the PR that `e2e-attest-pr` passes its assertions, and on the branch push that `e2e-attestation.yml` attests, `verify` succeeds, and no package appears under this repository's GHCR namespace. Then remove the temporary trigger before the PR leaves draft.
- [x] 7.5 Add the attestation section of `docs/OPTIONAL_SCANNERS.md` (permissions to grant and their inheritance, the public Sigstore log, the verify command, the index digest for multi-arch images, the scan-before-push recipe), and the ADR "Attest SBOMs only when asked and outside pull requests" at the next free number with its index row. Add the five optional jobs to `docs/diagrams/security-workflow.drawio` and run `just export-diagrams`, which exports its PNG and rewrites `security-workflow.drawio.sha256`. Verify with `docs.bats` (sidecar matches the `.drawio`), the `.drawio` parsing as XML with `yq -p xml`, and by viewing the PNG.

## 8. Integration checks

- [x] 8.2 On the final commit, run `ci.yml` on the PR, `scheduled-security.yml` with `workflow_dispatch` (it already exists on `main`), `openspec validate add-optional-scanners --strict --no-interactive` and `just check`, then repeat the base task 13.3 read-through (British English, no AI attribution, no private or proprietary references) over every file this change adds. Verify that all are green, and put the run links and the read-through note in the PR's Test section.

## Workflow follow-up

These run outside the implementation pull request, so they are not tasks of this change.

- **Integration check (was task 8.1), deferred to the maintainer and tracked in
  [issue #4](https://github.com/u-ways/oss-security-workflows/issues/4).** It runs in
  `u-ways/fastapi-app-template`, which this build may only read. From a throwaway branch there, call
  `security.yml` at a released commit on `push`:
  - with `attest-sbom: true` for the pinned public `python:3.14.10-slim` index digest, every default
    scan off and `container-scan-fail-on: ""`, granting `id-token: write` and `attestations: write`,
    then run the printed `gh attestation verify` command with `--repo u-ways/fastapi-app-template`
  - with `zap: true` on the template's published image by digest and
    `zap-container-env: AUTH_ENABLED=false`. This leg waits until the template publishes an image:
    on 2026-12-01 `ghcr.io/u-ways/fastapi-app-template` answered `NAME_UNKNOWN`.

  Done when both calls pass and the verification succeeds, with the run links on the issue and the
  throwaway branch deleted.
- **Post-merge check (was task 8.3), before `v1.1.0` is published.** Confirm that the first push to
  `main` runs `e2e-attestation.yml` green (attest and verify) and that `ci.yml` passes `Checks` with
  `e2e-attest-pr` skipped. Link both runs in a comment on the merged PR. If either fails, open a fix
  PR before `v1.1.0` is published, or revert the merge commit if the fix is not small.
- Archive with `openspec archive add-optional-scanners -y` in the implementation PR once CI is
  green, as the archive guidance in `openspec/config.yaml` says, after `add-security-workflow` is
  archived (the MODIFIED requirements need its specs).
- Publish as `v1.1.0` only after the post-merge check is green, following the base `docs/RELEASING.md` minor
  procedure: rename the drafted patch to `v1.1.0`, then run `just publish-release v1.1.0`, which
  moves `v1`, with notes listing the new inputs.
