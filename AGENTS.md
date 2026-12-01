# AGENTS.md

Guidance for anyone, human or automated, who changes this repository.

## Purpose

`oss-security-workflows` ships one reusable GitHub Actions workflow,
`.github/workflows/security.yml`, that gives any repository a complete security
scan with popular open-source scanners and a single `Result` check that a ruleset
can require. The workflow composes composite actions from this repository, resolved
at the same commit as the workflow the caller pinned.

## Inventory

| Path | What it holds |
|---|---|
| `.github/workflows/security.yml` | The reusable workflow: the public interface. |
| `.github/workflows/ci.yml` | This repository's CI: lint, unit, rule, action, gate and e2e tests, and the self-scan. |
| `.github/workflows/scheduled-security.yml` | The weekly self-scan with Scorecard and full secrets history. |
| `.github/workflows/draft-release.yml`, `publish-release.yml` | Release drafting and the floating major tag check. |
| `.github/workflows/e2e-attestation.yml` | The SBOM attestation proven on every push to `main`: attests the pinned public e2e image digest, pushing nothing, then verifies it with `gh attestation verify`. |
| `.github/actions/<name>/` | One composite action per tool or reporting step; logic in `*.sh` and `*.jq` beside `action.yml`. |
| `.github/actions/lib/` | Shared bash and jq: output helpers, the installer, paths, exclusions, gates, SARIF and rendering. |
| `.github/actions/lib/history-range.sh` | The commits a change adds, shared by gitleaks and TruffleHog. |
| `.github/actions/lib/registry-auth.sh` | The registry credential choice, shared by the syft image SBOM and the ZAP pull. |
| `.github/actions/codeql/` | The optional CodeQL job's action: language detection, one database per language from the pinned bundle, and the normaliser. |
| `.github/actions/trufflehog/` | The optional TruffleHog job's action: the shared commit range as TruffleHog flags, the scan, and the allow-list projection with its log guard. |
| `.github/actions/zap/` | The optional ZAP API scan's action: image loading with temporary registry credentials, the isolated container and its readiness waiter, the rendered Automation Framework plan, and the report reduction and normaliser. |
| `.github/actions/attest-sbom/` | The optional SBOM attestation's action: the preflight and SBOM checks, `actions/attest`, the summary with its verify command, and the detail `Result` shows. |
| `.github/actions/osv-scanner/` | The optional OSV-Scanner job's action: scan, normaliser and the merge of `sca-exclusions` into `osv-scanner-exclusions`. |
| `.github/rulesets/` | Repository rulesets as code, applied with `just apply-rulesets`. |
| `.github/actionlint.yaml` | actionlint settings for this repository: accepts the `ubuntu-26.04` label and ignores the `job.workflow_*` contexts the pinned actionlint does not know. |
| `.github/zizmor.yml` | zizmor settings for this repository: turns off the `self-repository` audit, with the reason. |
| `.github/renovate.json` | Renovate: tool versions in `versions.json` and action digests, each at least 7 days old; test data ignored. |
| `.github/release.yml` | The groups of the release notes GitHub generates for each draft. |
| `.semgrepignore` | Replaces Opengrep's built-in ignore list, so the SAST fixtures under `tests/` are scanned in this repository's e2e calls. |
| `.shellcheckrc` | shellcheck settings: follow sourced files and allow single-quoted jq and yq programs. |
| `versions.json` | Every pinned tool and image with its SHA-256 digest. The only place a version is written. |
| `scripts/` | Repository scripts behind the `just` recipes. |
| `tests/unit/` | bats unit tests, helpers and PATH stubs. |
| `tests/samples/<name>/` | Stored inputs and golden outputs per tool or library: native scanner outputs and normalised documents, and the inputs of `report-findings`, `render`, `sarif`, `plan-scans`, `comment`, `resolve-image` and `setup-tools`. |
| `tests/fixtures/<scan>/{planted,clean}/` | Fixtures for the e2e calls and gate tests. Planted fixtures are vulnerable on purpose. |
| `tests/sast-rules/` | Test targets for the default Opengrep rules. |
| `tests/e2e/` | Expectations and the assertion scripts for the e2e calls (`assert.sh`, `check-logs.sh`) and the gate tests (`assert-gate-failure.sh`, `check-secret-absent.sh`), the attestation check of `e2e-attestation.yml` (`verify-attestation.sh`), and the local TruffleHog verification endpoint (`verifier.py`). |
| `docs/` | Guides, ADRs (`docs/adr/`) and the draw.io diagram (`docs/diagrams/`). |
| `openspec/` | Specifications and changes (OpenSpec). |

## Bootstrap

A machine without `just` installs every pinned tool into `.tools/bin` and runs the
checks with:

```bash
./scripts/install-tools.sh && .tools/bin/just check
```

`just` with no arguments lists every recipe.

## Validation contract

`just check` must pass before a change is committed. It runs shell lint, workflow
lint, the unit tests, the Opengrep rule tests, the offline versions check and
`openspec validate --all --strict`. CI runs the same recipes.

## Conventions

- `just` is the only command surface. Recipes are named `[verb]-[noun]` and CI
  steps call recipes, never inline commands.
- Action logic lives in bash scripts and jq filters tested with bats. `action.yml`
  files only map inputs to `env` and call scripts. Scripts never contain `${{`.
- Every tool version and digest lives in `versions.json`; third-party actions are
  pinned by full commit SHA with a `# vX.Y.Z` comment.
- Conventional Commits, signed, squash-merged. No AI attribution in commits, pull
  requests or files.
- British English, short sentences, tables for reference material.
- Decisions go in `docs/adr/NNN-kebab-title.md` (see `docs/adr/AGENTS.md`).
- Behaviour changes start as an OpenSpec change under `openspec/changes/`.
