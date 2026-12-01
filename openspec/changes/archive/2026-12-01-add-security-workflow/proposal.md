# Proposal: add the reusable security workflow

## Why

The repository is empty apart from a licence, yet the other projects in this platform
(`fastapi-app-template`, the apps it generates, and `oss-platform`) need one security gate that
every repository can call from CI and that a ruleset can require as a single check. Today each
repository would have to wire scanners by hand, pick its own versions and invent its own reporting,
so results are inconsistent and nothing proves that a scan ran.

Recent supply-chain attacks on scanners (for example the March 2026 compromise of Trivy's release
and GitHub Actions, CVE-2026-33634) also show that a security workflow must control exactly which
scanner binary runs and how soon it adopts a new release. Pinned, checksum-verified binaries with a
minimum release age are therefore part of the problem, not an implementation detail.

## What Changes

- Add `.github/workflows/security.yml`, a reusable workflow (`on: workflow_call`) with typed
  inputs, optional secrets and outputs, one job per scan, least-privilege permissions per job, and a
  final `Result` job (`if: always()`, `permissions: {}`) that is the only check a ruleset needs.
- Add a `Plan` job that validates every input before any scan starts and decides which scans run,
  with a stated reason for each scan it skips (turned off, merge queue, not a pull request, no
  image, not a public repository).
- Compose the scans from composite actions in the same repository (`.github/actions/<name>/`),
  resolved at the same commit as the workflow the caller pinned. Callers pin `security.yml` only.
- Default scans, each a pinned CLI binary verified by SHA-256 before it runs:
  - SCA: syft builds an SBOM of the repository's lockfiles, grype scans it, and a lockfile coverage
    check fails when manifests have nothing for the scanner to resolve.
  - Licences: grant checks the repository SBOM against a default or caller-supplied policy.
  - SAST: Opengrep with a curated, MIT-licensed rule set kept in this repository, plus caller rules.
    Opengrep's built-in ignore list (which skips `tests/`, `build/`, `vendor/` and similar
    directories unless the repository has a root `.semgrepignore`) is kept and documented.
  - Secrets: gitleaks over the working tree and over the commits a pull request or push adds.
  - IaC: checkov over Terraform, Kubernetes, Helm and Dockerfiles, plus hadolint for Dockerfiles.
  - Workflow lint: zizmor and actionlint over the caller's GitHub Actions workflows and actions.
  - Container scan: syft and grype over one image per call, from a registry or a same-run
    `docker save` tar artifact, with the image ID (as Docker's image store reports it), the config
    digest, the registry digest and per-severity counts as outputs.
  - Dependency review on pull requests, through the dependency graph compare API.
  - OpenSSF Scorecard, opt-in, on public repositories only.
- A shared reporting contract for every scanner: a normalised findings document, report
  artifacts named `<tool>.scan[.<slug>].json|sarif` with a duplicate-name check, opt-in Code
  Scanning upload that only warns on failure, a step summary, one sticky PR comment per tool,
  `<scan>-fail-on` severity gates with documented defaults, time-boxed `ID,YYYY-MM-DD`
  exclusions with an exclusive expiry, path exclusions, and skipping scans in the merge queue
  unless the caller asks otherwise.
- One versions file (`versions.json`) that holds every tool pin and digest.
- Tests: bats unit tests for all action logic, Opengrep rule tests, static checks of
  `security.yml`, action-level tests for failure paths, gate tests that run the real scanners on
  planted fixtures with default gates, end-to-end self-calls of `security.yml` on planted and clean
  fixtures with assertions on the reports, and a self-scan with default gates.
- Release and repository settings: a draft release on every merge to `main`; publishing with
  `just publish-release`, which moves the floating `v1` tag with the owner's credentials (the job
  token is not relied on: its tag moves are undocumented behaviour, see ADR 010), checked by a
  read-only workflow; rulesets as code, Renovate for pins, `just` recipes as the only command
  surface, a bootstrap script for machines without `just`, README quick start pinned by SHA, FAQ,
  permissions and inputs reference, ADRs and a draw.io diagram.

There are no breaking changes: the repository has no callers yet. Input, output and artifact names
become a contract from `v1.0.0`.

## Capabilities

### New Capabilities

- `security-workflow`: the reusable workflow's interface (inputs, secrets, outputs), input
  validation and scan planning, the job graph, per-job permissions, merge-queue behaviour, the
  `Result` check, same-commit composition of actions, and pinned tool installation.
- `reporting`: the contract every scanner follows: normalised findings, artifact names and the
  duplicate-name check, SARIF upload, step summary, sticky PR comments, severity gates,
  time-boxed and path exclusions, and safe rendering of untrusted report content.
- `sca`: dependency vulnerability scanning of the repository (syft SBOM plus grype), the lockfile
  coverage check, and dependency review of pull requests.
- `sbom-licences`: SBOM artifacts for the repository and for scanned images, and the licence
  policy check with grant.
- `sast`: static analysis with Opengrep, the curated MIT-licensed rule set and its tests, and
  caller-supplied rules.
- `secrets`: secret scanning with gitleaks over the working tree and the changed commits, with
  redaction and fingerprint exclusions.
- `iac`: misconfiguration scanning with checkov and Dockerfile linting with hadolint, with a
  curated severity map.
- `workflow-lint`: GitHub Actions workflow and action analysis with zizmor and actionlint.
- `container-scan`: one-image-per-call vulnerability scanning from a registry or a same-run tar,
  image reference validation, registry credentials handling, and image outputs.
- `repo-posture`: opt-in OpenSSF Scorecard checks on public repositories.
- `testing-and-release`: unit, rule, action-level and end-to-end tests, the self-scan, pins and
  their upkeep, release drafting and the floating major tag, rulesets as code, `just` recipes and
  the documentation that ships with the workflow.

### Modified Capabilities

None. The repository has no specs yet.

## Impact

- New files: `.github/workflows/{security,ci,scheduled-security,draft-release,publish-release}.yml`,
  `.github/actions/<name>/` composite actions with their scripts, `versions.json`, `justfile`,
  `.project-version`, `.semgrepignore`, `.github/rulesets/*.json`, `.github/renovate.json`,
  `.github/zizmor.yml`, `scripts/`, `tests/`, `docs/`, `README.md`, `SECURITY.md`, `AGENTS.md`.
- New external dependencies, all pinned and checksum-verified: syft 1.57.2, grype 0.122.1,
  grant 0.8.0, Opengrep 2.0.0, gitleaks 8.30.1, hadolint 2.15.1, zizmor 1.33.1, actionlint
  1.7.12, OpenSSF Scorecard 5.7.0 and checkov 3.4.5 (the latest release that ships a Linux
  binary); dev tools just, bats-core, shellcheck, shfmt, yq and the OpenSpec CLI. Third-party actions are limited to
  `actions/checkout`, `actions/upload-artifact`, `actions/download-artifact` and
  `github/codeql-action/upload-sarif`, each pinned by commit SHA.
- Callers must grant `actions: read`, `contents: read`, `pull-requests: write` and
  `security-events: write` on the calling job, plus `packages: read` to scan private GHCR images.
- Downstream: `fastapi-app-template` (changes `rebuild-template` and `add-platform-integration`)
  and the apps it generates call `security.yml` and require `Security / Result`. Callers need no
  set-up hook such as a `setup-env` action: v1 reads `uv.lock` and the other lockfiles directly and
  never runs repository code. A caller that scans a saved image before pushing compares the
  `image-id` output with `docker image inspect --format '{{.Id}}'` after `docker load`.
  `oss-platform` can read the image vulnerability counts output, which counts every active
  finding and has a `fixable` breakdown; the default container gate (`CRITICAL|fixed`) is looser
  than an admission policy that denies any Critical. The sibling change `add-optional-scanners`
  builds on the contracts defined here: it extends the open ones with ADDED requirements,
  modifies five `reporting` requirements, and is archived after this change.
- The repository owner must install the Renovate GitHub app, apply the rulesets with an admin
  token, and publish releases with `just publish-release`; all three are documented manual steps.

## Out of scope

- Optional scanners (OSV-Scanner, CodeQL, TruffleHog, OWASP ZAP) and SBOM attestation: change
  `add-optional-scanners`.
- Trivy in any form, commercial scanners, and any scanner that needs an account or API key.
- Running repository code during scans (no build or set-up hook in v1), GitHub Enterprise Server,
  and runners other than Linux x86-64.
- Per-action versioning or publishing the composite actions as a public interface.
- Publishing Scorecard results to the OpenSSF API (needs the workflow in the scanned repository).

## Sources

- GitHub `job` context (`job.workflow_repository`, `job.workflow_sha`):
  https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context and the
  changelog https://github.blog/changelog/2026-09-03-github-actions-early-september-2026-updates
- Reusable workflows: https://docs.github.com/en/actions/how-tos/reuse-automations/reuse-workflows
- CVE-2026-33634 (Trivy ecosystem compromise): https://nvd.nist.gov/vuln/detail/CVE-2026-33634
- Opengrep rules fork licence (LGPL-2.1 with the Commons Clause, archived):
  https://github.com/opengrep/opengrep-rules
- Opengrep 2.0.0 built-in ignore list and CLI flags:
  https://github.com/opengrep/opengrep/blob/v2.0.0/src/targeting/Semgrepignore.ml and
  https://github.com/opengrep/opengrep/blob/v2.0.0/src/osemgrep/cli_scan/Scan_CLI.ml
- Docker Engine 29 release notes (containerd image store default for fresh installs):
  https://docs.docker.com/engine/release-notes/29/
- checkov 3.4.5 release with the Linux binary: https://github.com/bridgecrewio/checkov/releases/tag/3.4.5
- Dependency graph compare API:
  https://docs.github.com/en/rest/dependency-graph/dependency-review
- Release pages of every pinned tool, listed with digests in `design.md`.
