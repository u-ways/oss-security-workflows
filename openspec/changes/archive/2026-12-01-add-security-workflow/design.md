# Design: add the reusable security workflow

## Context

See `proposal.md` for the motivation. This section records only the facts and constraints that
shape the approach. Every fact was checked on 2026-12-01 unless marked otherwise.

- The repository is public, MIT-licensed, owned by a personal account (not an organisation) and
  holds only `LICENSE` and `openspec/`. Secret scanning and push protection are on; default
  workflow permissions are read-only. Personal repositories cannot use merge queues, so
  `merge_group` handling exists for callers in organisations only.
- A reusable workflow resolves `uses: ./path` against the caller's workspace, not its own
  repository. Since September 2026 GitHub documents `job.workflow_repository`,
  `job.workflow_sha`, `job.workflow_ref` and `job.workflow_file_path`, which identify the workflow
  file that defines the running job, and shows them used with `actions/checkout` to check out a
  reusable workflow's own source. The `job` context is allowed in `jobs.<id>.steps.with`. They are
  not available on GitHub Enterprise Server.
  (contexts reference: https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context;
  changelog: https://github.blog/changelog/2026-09-03-github-actions-early-september-2026-updates)
- `ubuntu-26.04` is a GA GitHub-hosted runner and the current `ubuntu-latest`. Its image ships
  bash 5.3, jq 1.8.1, yq 4.54.3, GitHub CLI 2.105, Docker 29.4, Python 3.14 and Node 24.
- `actions/upload-artifact` v7 can upload one file without zipping (`archive: false`, the artifact
  takes the file's name). Spike S3 showed that with `archive: false` it does not refuse a name that
  already exists, even with `overwrite: false`: two jobs, or a re-run, leave two artifacts with one
  name, and a pattern download keeps one of them.
- The Opengrep rules fork (`opengrep/opengrep-rules`) is archived and licensed LGPL-2.1 with the
  Commons Clause; the Semgrep registry rules use the Semgrep Rules License. Neither is open source,
  so neither may be the default rule source. MIT rule sets that exist (for example
  `elttam/semgrep-rules`, `0xdea/semgrep-rules`, `dgryski/semgrep-go`) cover C, Java or Go only.
- The dependency graph compare API (`GET /repos/{owner}/{repo}/dependency-graph/compare/{base}...{head}`)
  needs only `contents: read` and returns added and removed packages with advisory severities.
- checkov 3.4.5 (2026-11-12) and every release checked before it, back to 3.3.25, publish
  `checkov_linux_X86_64.zip` as a release asset; 3.4.6, 3.4.10, 3.4.11 and 3.4.12 publish none.
  checkov publishes no image on GHCR; `docker.io/bridgecrew/checkov` is the official image.
- Opengrep 2.0.0 (source `src/targeting/Semgrepignore.ml`, `src/osemgrep/cli_scan/Scan_CLI.ml`):
  - When the project root (the git root) has no `.semgrepignore`, a built-in ignore list applies:
    `.git`, `build/`, `vendor/`, `dist/`, `*.min.js`, `node_modules/`, `.venv/`, `test/`,
    `tests/`, `testsuite/`, `*_test.go` and a few more. Any root `.semgrepignore`, even an
    empty one, replaces it.
  - Rule IDs from a local config file are prefixed with the file's dotted directory path unless
    `--no-rewrite-rule-ids` is passed.
  - `--disable-version-check` is accepted but inert: Opengrep never contacts a version server.
  - `--exclude` patterns anchor at the project root when they contain a slash, so
    `--exclude=/tests/fixtures` excludes only that directory. By default only git-tracked files
    are scanned.
- Docker 29 makes the containerd image store the default for fresh installs, and the
  `ubuntu-26.04` image does not override it. Under that store `docker image inspect --format
  '{{.Id}}'` returns the digest of the image's top-level descriptor (an OCI image index when
  BuildKit attaches attestations), not the config digest the classic store reports. Observed on
  the development server (Docker 29.9.2) and, in spike S3, on `ubuntu-26.04` (image 20261122.9.1,
  Docker 29.4.2). Without attestations the containerd store names the image by a single manifest
  and `.Id` is that manifest's digest. A classic-store `docker save` (Docker 25 and later) also
  writes an `index.json`, but its `.Id` is the config digest; only the classic store writes the
  legacy `repositories` file.
- Public projects report that GitHub refuses a GitHub App token, which the job token is, ref
  updates whose targets differ under `.github/workflows/` ("refusing to allow a GitHub App to
  create or update workflow … without `workflows` permission"), and `permissions:` has no
  `workflows` scope. GitHub does not document this. Spike S4 found the opposite for tags: the job
  token moved a tag between commits already on the remote, whether or not they differed under
  `.github/workflows/` (ADR 010).
- The repository's dependency graph was off, so the compare API answered `403 Forbidden`.
  Turning on Dependabot alerts on 2026-12-01 turned it on; Dependabot security updates stay off.
- syft 1.57.2 lists a lockfile's own project (the npm root package, the uv virtual project) as a
  package (spike S2), so an SBOM of a project with no dependencies still holds that project.
- The development machine is headless Linux x86-64 without root; tools must install user-space.
  It has neither `just` nor the OpenSpec CLI yet, and `~/.local/bin` is not on the non-interactive
  `PATH`. The owner's workstation has `just` and `gh` but no `kubectl` or `helm`; neither is
  needed here.
- The sibling change `add-optional-scanners` builds on this change's contracts: the plan's skip
  reasons, the four base permissions, `.github/actions/<name>/`, the normalised findings document
  as `<tool>.scan[.<slug>].json`, `versions.json`, Renovate, the doc-drift test, the "Gate tests"
  matrix, the score-to-level helper `lib/cvss.jq` (D9) and the gitleaks commit range (D10). The
  skip reasons and the rule about what may fail a scan job are written here as open contracts
  that it extends with ADDED requirements. Five `reporting` requirements are closed on a point it
  extends (finding locations, artifact names, tools without SARIF, the SARIF category, and the
  gate grammar with its list of inputs that accept `|fixed`), so it carries those as MODIFIED
  and is archived after this change. Its fixtures also live under `tests/fixtures/`, which the
  self-scan excludes.

## Goals / Non-Goals

**Goals:**

- A caller adds one job, pins one SHA, grants four permissions and gets every default scan with a
  single required check.
- What runs is exactly what the caller pinned: the same commit's actions and the same verified
  scanner binaries, every time.
- One reporting contract, so adding a scanner (as `add-optional-scanners` does) means writing a
  runner and a normaliser, not a new reporting stack.
- Every behaviour in the specs has a test that runs locally with `just check` or in CI.

**Non-Goals:**

- No set-up hook that runs repository code to resolve dependencies; v1 scans lockfiles only.
  Callers therefore need no `setup-env` or similar action: `security.yml` reads `uv.lock` and the
  other lockfiles directly (ADR 009).
- No arm64 or macOS runners, no GitHub Enterprise Server.
- No dashboard or long-term storage of findings beyond Code Scanning and artifacts.
- No automatic fixing (for example Renovate-style upgrades) of scanned repositories.

## Decisions

### D1. Compose actions from the workflow's own commit

Each job first checks out the caller's repository (for scan jobs), then checks out this repository
at the workflow's own commit into a reserved sub-directory, and runs local actions from there.
Every `actions/checkout` step in `security.yml`, including the caller checkout, sets
`persist-credentials: false`, so the job token (which can write pull request comments and Code
Scanning alerts) never sits in `.git/config` beside a scanner. gitleaks' git mode reads local
history and needs no credentials. A static check enforces this.

```yaml
- name: "Reserve the workflow's directory"
  # language=bash
  run: |
    if [[ -d .git ]] && git ls-files --error-unmatch .oss-security-workflows >/dev/null 2>&1; then
      echo "::error title=Security::.oss-security-workflows is reserved by the security workflow. Rename it in your repository."
      exit 1
    fi
    rm -rf .oss-security-workflows   # a leftover from an earlier run on a persistent runner
    if [[ -d .git ]]; then printf '/.oss-security-workflows/\n' >> .git/info/exclude; fi
- name: "Check out the security workflow at its own commit"
  uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
  with:
    repository: ${{ job.workflow_repository }}
    ref: ${{ job.workflow_sha }}
    path: .oss-security-workflows
    sparse-checkout: .github/actions
    persist-credentials: false
- id: opengrep
  uses: ./.oss-security-workflows/.github/actions/opengrep
```

Sparse checkout in cone mode also brings the root files (`versions.json`, `README.md`, `LICENSE`),
which the actions need, and nothing from `tests/`, so no planted fixture ever lands in a caller's
workspace. Scanners exclude `.oss-security-workflows/` explicitly and the path filter in reporting
drops anything that slips through.

Only a path the caller tracks in git is a clash. In jobs that do not check out the caller (`plan`,
`result`, `container-scan`) the directory can only be a leftover from an earlier run on a
persistent self-hosted runner, so the step removes it without an error.

| Alternative | Why not chosen |
|---|---|
| Embed scripts into `security.yml` with a generator and a drift check | One pin covers everything, but a 2,000-line workflow file is hard to review, and composite actions with `uses:` steps (upload-artifact, upload-sarif) cannot be embedded. |
| `uses: u-ways/oss-security-workflows/.github/actions/x@v1` or `@main` | A caller's SHA pin no longer covers the actions; a release would need a self-referencing rewrite commit. Kept only as the fallback below. |
| Check out at `github.workflow_sha` | That is the caller's top-level workflow, not this one. |
| Read `job_workflow_sha` from an OIDC token | Needs `id-token: write` on every caller. |
| GitHub's `uses: $/…` self-repository syntax (July 2026) | Resolved at the pinned commit in spike S1 with no checkout, but the pinned actionlint 1.7.12 rejects it and it needs runner 2.336.0 or later. Recorded in ADR 001 to revisit. |

**Fallback (spike S1):** if `job.workflow_*` is empty or the checkout fails in a cross-repository
call, replace each local `uses:` with `u-ways/oss-security-workflows/.github/actions/<name>@main`
(the owner's stated preference), drop the self-checkout (the runner downloads the whole repository
for each remote action, so `versions.json` is found relative to `GITHUB_ACTION_PATH`), and record
in ADR 001 and the README that a caller's SHA pin then covers `security.yml` but not the actions.
Under the fallback, references to `u-ways/oss-security-workflows/` are exempt from the 40-character
SHA check in `static-workflows.bats` (the exemption names this repository only), and
`.github/zizmor.yml` sets the `unpinned-uses` policy `u-ways/oss-security-workflows/*: ref-pin`
with a comment giving the reason, so the self-scan's default gate still passes.

### D2. One job per scan, plus Plan and Result

| Job id | Name | Runs when | Tools | `permissions` |
|---|---|---|---|---|
| `plan` | Plan | always | none | `{}` |
| `sca` | SCA | `sca` or `licences` | syft, grype, grant | base set |
| `sast` | SAST | `sast` | opengrep | base set |
| `secrets` | Secrets | `secrets` | gitleaks | base set |
| `iac` | IaC | `iac` | checkov, hadolint | base set |
| `workflow-lint` | Workflow lint | `workflow-lint` | zizmor, actionlint | base set |
| `container-scan` | Container scan | `image` or `image-artifact` | syft, grype | none (inherits) |
| `dependency-review` | Dependency review | `dependency-review` and `pull_request` | GitHub API | base set |
| `scorecard` | Scorecard | `scorecard` and public | scorecard | `actions: read`, `contents: read`, `pull-requests: write` |
| `result` | Result | `always()` | none | `{}` |

The base set is `actions: read` (list run artifacts for the duplicate check), `contents: read`
(check out, dependency graph), `pull-requests: write` (sticky comments) and
`security-events: write` (SARIF). `scorecard` has no SARIF in v1 (D6), so it does not ask for
`security-events: write`. GitHub fails a run at start-up when any job, even a skipped one,
asks for more than the caller granted, so no fixed block may exceed the base set. The workflow has
no top-level `permissions` block so that `container-scan` inherits the caller's grant (and
`packages: read` when given); zizmor's `excessive-permissions` finding on that job is ignored
inline with the reason.

Grouping SBOM, grype and grant in one job means the published SBOM is the one both tools
evaluated. One job per scan otherwise keeps failure attribution and toggles simple. On private
repositories each job is billed for at least a minute; the FAQ lists the toggles that cut cost.

Rejected: three coarse jobs (SCA, SAST, container), because
secrets, IaC and workflow lint would then share failure attribution with unrelated scans; and one
job per tool (twelve or more), because the sub-minute jobs add billed minutes and queue time on
free-tier concurrency (20 jobs) with no gain in clarity.

### D3. A Plan job validates everything first

`plan` receives `toJSON(inputs)`, the event name, the pull request base and head SHAs and the
repository name. Its script (`.github/actions/plan-scans/plan-scans.sh`) collects every validation
error before exiting, writes them as `::error title=Security: <input>::…`, and on success outputs:

| Output | Content |
|---|---|
| `run` | JSON object `{ "<job id>": true\|false }` used in every scan job's `if:` |
| `reasons` | JSON object `{ "<job id>": "<reason>" }` for skipped jobs, with the exact wording in the security-workflow spec |
| `artifact-slug` | sanitised slug, possibly empty |
| `exclude-paths` | normalised newline-separated prefixes, always including `.oss-security-workflows` |
| `image-ref` | normalised image reference or empty |
| `visibility` | `public`, `private` or `internal` from `gh api repos/{repo} --jq .visibility` (metadata access only) |

Every path input is relative to the repository root, never to `working-directory`.
`exclude-paths` is split on newlines and commas, each entry is trimmed of surrounding whitespace
and empty entries are dropped before validation, so the self-scan's
`tests/fixtures, tests/samples, tests/sast-rules` is valid. `artifact-retention-days` must be an
integer from 1 to 90. `runs-on` is not validated: `Plan` itself runs on the same expression, so a
malformed JSON value fails at job set-up before any step runs; the README says so. `Result` reads
`run` to tell a planned job that GitHub skipped (for example after an expression error) from one
the plan skipped on purpose.

Validating in each job instead was rejected: errors would surface only after runners spin up,
several jobs would report the same mistake, and merge-queue and visibility rules would be
duplicated in `if:` expressions.

### D4. Pinned binaries from one versions file

`versions.json` at the repository root is the only place that names a tool version or digest. The
installer `.github/actions/lib/install-tool.sh <name> <bin-dir>` reads it with jq, downloads over
HTTPS with retries into `$RUNNER_TEMP/osw/downloads`, verifies SHA-256 with `sha256sum -c`,
extracts the named binary, runs the version command and compares the version, then prepends the
directory to `PATH`. It refuses to run on anything but `Linux` `x86_64`. Nothing is restored from
the Actions cache, because a poisoned cache could replace a security binary. A digest proves we
run the release we reviewed, not that the release is benign: Trivy 0.69.4 was a malicious release
published with stolen credentials on 2026-03-19 and recorded as CVE-2026-33634 on 2026-03-23. The
7-day minimum release age, enforced by `just verify-versions` and Renovate, gives the community
time to catch such a release before we adopt it.

Each scanner action installs its own tools; `.github/actions/setup-tools` wraps the same script
for this repository's CI. Locally, `scripts/install-tools.sh` (bash, `curl`, `sha256sum`, `tar`,
`unzip` and `jq` only) installs every `versions.json` tool, `just` included, into `.tools/bin`,
so a machine without `just` can bootstrap itself with
`./scripts/install-tools.sh && .tools/bin/just check`; the `install-tools` recipe calls the same
script. The installer handles `.tar.gz`, `.tar.xz`, `.zip` and bare-binary assets.

Pins (all latest releases at least 7 days old on 2026-12-01, except checkov, which is the latest
release that ships a Linux binary; digests from the GitHub release asset API, cross-checked
against each project's published checksums file where one exists):

| Name | Version | Published | Asset | SHA-256 |
|---|---|---|---|---|
| syft | 1.57.2 | 2026-11-16 | `syft_1.57.2_linux_amd64.tar.gz` | `ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b` |
| grype | 0.122.1 | 2026-11-18 | `grype_0.122.1_linux_amd64.tar.gz` | `f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538` |
| grant | 0.8.0 | 2026-11-16 | `grant_0.8.0_linux_amd64.tar.gz` | `d0e545dd4ce42566c1a0fc97c355777a4ad0375f67508359ade40d1d80a11074` |
| opengrep | 2.0.0 | 2026-11-13 | `opengrep_linux_x86` | `37e93f4da5fd04a18c5c1febbdd12f7e98dfccd4d0c9cf2593bcb25eeb462da0` |
| gitleaks | 8.30.1 | 2026-03-21 | `gitleaks_8.30.1_linux_x64.tar.gz` | `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb` |
| hadolint | 2.15.1 | 2026-07-31 | `hadolint-linux-x86_64` | `c7187db94eeeeca956519a6af171adc31453941a1e777961f6e680f697c8c507` |
| zizmor | 1.33.1 | 2026-11-22 | `zizmor-x86_64-unknown-linux-gnu.tar.gz` | `3e6a301c7a820a2501915f5a9de8c0486da82bdec7965f068477538a98743d43` |
| actionlint | 1.7.12 | 2026-03-30 | `actionlint_1.7.12_linux_amd64.tar.gz` | `8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8` |
| scorecard | 5.7.0 | 2026-11-19 | `scorecard_5.7.0_linux_amd64.tar.gz` | `3b08ec0a8681806c3e744ec9210742a502c7d66f06f25523b70f7128738235d3` |
| checkov | 3.4.5 | 2026-11-12 | `checkov_linux_X86_64.zip` | `8b088b4b7c0ffffa47c5c463978057187c457b62ccdcc2137697d5b3be3de79e` |
| just (dev) | 1.59.0 | 2026-10-15 | `just-1.59.0-x86_64-unknown-linux-musl.tar.gz` | `409044617b6f06517c1035e55ca38c8c856ff8b650e41bc2aa1ef82d5903a23e` |
| bats-core (dev) | 1.14.0 | 2026-07-21 | source archive `v1.14.0.tar.gz` | `bb537b70b15b732f6d8827dd6578e3d8ce166636ce1f18ea9a074184fcce9177` |
| shellcheck (dev) | 0.11.0 | 2025-08-04 | `shellcheck-v0.11.0.linux.x86_64.tar.xz` | `8c3be12b05d5c177a04c29e3c78ce89ac86f1595681cab149b65b97c4e227198` |
| shfmt (dev) | 3.14.1 | 2026-09-06 | `shfmt_v3.14.1_linux_amd64` | `76e77641faa025814b77f153b29796b8e6fa2fca03e0c76a691608b86c7ea7bf` |
| yq (dev) | 4.54.3 | 2026-11-09 | `yq_linux_amd64` | `129534601871538efe0ba4c5e62a34fb1d5f469bcb975c4fddeb467d82974973` |
| openspec (dev) | 2.1.1 | 2026-11-19 | `openspec-linux-x64.tar.gz` | `22f0c7c96cc14138becb42aa98e589050c94cda793cbefd7e7ac2d7dee78b6d5` |

The e2e registry image is also pinned here, under `images`, as `registry.k8s.io/pause:3.10` with
digest `sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a`.

Fallback pins kept in ADR 002 only: Opengrep 1.33.1 `opengrep_manylinux_x86`
`46e8133cc490f9f50518061590ce2f6be5a08afaeda034471c0ceda4b3899808`, and the checkov image
`docker.io/bridgecrew/checkov:3.4.6` with index digest
`sha256:b4b7e9d419ddb9ae7a257678ee39cb5d9e5569f604723297dd9cec7fd4571bff` (D11).

Third-party actions (pinned in `uses:` lines only, Renovate-managed):

| Action | Version | Commit |
|---|---|---|
| `actions/checkout` | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` |
| `actions/upload-artifact` | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` |
| `actions/download-artifact` | v8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` |
| `github/codeql-action/upload-sarif` | v4.39.4 | `1bd86f2fdb4b86187fa4059f16f31a3202acc9ea` |

`versions.json` shape (one entry shown; `tag` defaults to `v{version}`, `archive-path` defaults
to the binary name):

```json
{
  "description": "Every pinned tool and image. Edit versions here only, then run `just pin-versions`.",
  "tools": {
    "syft": {
      "role": "scanner",
      "repository": "anchore/syft",
      "version": "1.57.2",
      "asset": "syft_{version}_linux_amd64.tar.gz",
      "sha256": "ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b",
      "binary": "syft",
      "version-command": ["syft", "version"]
    },
    "bats": {
      "role": "dev",
      "repository": "bats-core/bats-core",
      "version": "1.14.0",
      "url": "https://github.com/bats-core/bats-core/archive/refs/tags/v{version}.tar.gz",
      "sha256": "bb537b70b15b732f6d8827dd6578e3d8ce166636ce1f18ea9a074184fcce9177",
      "install": "bats-core"
    }
  },
  "images": {
    "e2e-registry-image": {
      "role": "test",
      "image": "registry.k8s.io/pause",
      "version": "3.10",
      "digest": "sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a"
    }
  }
}
```

Rejected: vendor wrapper actions (anchore's scan and SBOM actions, the gitleaks action, which
needs a licence key for organisations, the Scorecard action, the dependency review action), because
they hide which binary runs and add a second update channel; Trivy, because of its 2026
supply-chain compromise; installing from `apt`, because versions differ per runner image.

### D5. Action logic in bash and jq, tested with bats

All logic lives in `*.sh` scripts and `*.jq` filters beside each `action.yml`; `action.yml` files
only map inputs to `env` and call scripts (`"${GITHUB_ACTION_PATH}/<name>.sh"`). Scripts use
`set -euo pipefail`, a header listing every variable they read and output they write,
`out_file="${GITHUB_OUTPUT:-/dev/stdout}"`, `summary_file="${GITHUB_STEP_SUMMARY:-/dev/null}"`,
`OSW_TODAY` as a date override, and never contain `${{`.

| Alternative | Why not chosen |
|---|---|
| TypeScript bundles with vitest | Each action would need a committed `dist/` bundle, a rebuild check, and a bot to rebuild Renovate PRs, which must push signed commits. Too much machinery for one maintainer, and a second language toolchain on every caller run. |
| Python stdlib scripts | Good JSON handling, but a second language beside the bash glue; jq is already on every runner and handles every transform needed here. |

bats-core 1.14.0 runs the tests with our own assertion helpers (no `bats-assert` dependency) and
PATH stubs for `gh`, `curl`, `docker`, `uname` and, where a test needs one, a scanner binary
that records its arguments and environment.

### D6. The reporting pipeline

Each tool action writes, under `$RUNNER_TEMP/osw/<tool>/`, the native report(s) and a
pre-exclusion normalised document, and outputs their paths. The job then calls
`.github/actions/report-findings` once per tool:

1. **Prepare** (`report-findings.sh prepare`): apply `exclude-paths` and the time-boxed exclusions,
   compute counts and the gate (and the default gate), mark excluded results in the SARIF artifact
   with a `suppressions` entry, write a copy for Code Scanning without excluded or inline-suppressed
   results (spike S3: Code Scanning ignores `suppressions`), stage `<tool>.scan[.<slug>].json|sarif|native.json` (`.sarif` only for
   tools that produce SARIF), and register each name in `$RUNNER_TEMP/osw/artifact-names`; a
   name already registered fails here.
2. **Upload** each staged file with `actions/upload-artifact` (`archive: false`,
   `overwrite: false`, `if-no-files-found: error`, `retention-days` from
   `artifact-retention-days`, `continue-on-error: true`). Unarchived artifacts can be fetched only
   with `actions/download-artifact` v8 or later; the README and FAQ say so with a pinned example.
3. **Check for duplicates** after every upload, because the upload does not refuse an existing
   name (spike S3): list the run's artifacts with that name
   (`GET /repos/{repo}/actions/runs/{run_id}/artifacts?name=`) and compare each other artifact's
   `created_at` with the current attempt's `run_started_at` (`GET …/runs/{run_id}/attempts/{attempt}`).
   Another artifact created during this attempt means a duplicate and records a failure; one from an
   earlier attempt means a re-run and records a warning; an API error records a warning.
4. **Upload SARIF** (the copy without excluded results) with `github/codeql-action/upload-sarif` (`category: <tool>[-<slug>]`,
   `continue-on-error: true`) when `upload-sarif` is `true`.
5. **Publish**: render the step summary and, on `pull_request` with `post-pr-comment`, upsert the
   sticky comment with `gh api` (paginate comments 100 per page, match `user.type == "Bot"` and
   the first line). A 403 warns. Write the tool's gate record to `$RUNNER_TEMP/osw/gates/<tool>.json`.
6. **Warn** once per failed upload.

The last step of every scan job is `.github/actions/enforce-gates`, which reads the gate records,
outputs the job `summary` and `errors` (a JSON array of the error messages it wrote, so the
action-level gate tests can assert on them), and fails with one error per breached gate or
duplicate name. A step that fails for a scanner error fails the job by itself; the pipeline
never turns an artifact, SARIF or comment failure into a job failure.

Normalised findings document (`schema: oss-security-workflows/findings/v1`):

```json
{
  "schema": "oss-security-workflows/findings/v1",
  "tool": { "name": "grype", "version": "0.122.1" },
  "scan": "sca",
  "slug": "",
  "target": { "kind": "repository", "ref": "tests/fixtures/sca/planted" },
  "evaluated_on": "2026-12-01",
  "findings": [
    {
      "id": "CVE-2020-1747",
      "aliases": ["GHSA-6757-jp84-gxfx"],
      "rule": null,
      "severity": "CRITICAL",
      "title": "PyYAML arbitrary code execution through full_load",
      "location": { "path": "tests/fixtures/sca/planted/requirements.txt", "line": null },
      "package": { "name": "pyyaml", "version": "5.3", "type": "python", "purl": "pkg:pypi/pyyaml@5.3", "fixed_in": ["5.3.1"] },
      "fixable": true,
      "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-1747",
      "excluded": null
    }
  ],
  "counts": { "critical": 1, "high": 0, "medium": 0, "low": 0, "unknown": 0, "excluded": 0 },
  "gate": {
    "input": "sca-fail-on", "fail_on": "HIGH|fixed", "breached": true, "blocking": 1,
    "default": { "fail_on": "HIGH|fixed", "breached": true, "blocking": 1 }
  },
  "notes": []
}
```

`excluded` is `null`, `{"by": "exclusion", "until": "YYYY-MM-DD", "reason": "…"}` or
`{"by": "path", "path": "<prefix>"}`. Findings are sorted by severity, then `id`, path and line,
and the document has no timestamps, so golden files are stable.

SARIF sources:

| Tools | SARIF |
|---|---|
| opengrep, checkov | Native SARIF from the same run, with locations rewritten to repository-relative paths; a unit test checks its rule IDs equal the normalised document's IDs. |
| grype, grype-image, gitleaks, hadolint, zizmor, actionlint, dependency-review | Derived from the normalised document by `.github/actions/lib/sarif.jq`. grype's own SARIF is not used: its `ruleId` is `<vulnerability>-<package>` and its locations come from the SBOM, so neither would match the contract. |
| grant, scorecard | None in v1: their findings have no file location. They upload no `.sarif` artifact and the `scorecard` job holds no `security-events: write`. |

`docs/REPORTING.md` documents the schema, names, SARIF sources, comment layout and gates.

Sticky comment layout (summary uses the same body without the marker):

```text
<!-- oss-security-workflows:grype[:<slug>] -->
### SCA: grype 0.122.1
Target `<ref>` · commit `<head sha 7>` · gate `HIGH|fixed` (`sca-fail-on`)

> [!CAUTION]   (breached) | [!WARNING] (active findings, not breached) | [!NOTE] (excluded only)
> <one sentence: what happened and which input to change>

| Critical | High | Medium | Low | Unknown | Excluded |
| 1 | 0 | 0 | 0 | 0 | 0 |

<details><summary>Findings (n, showing up to 50)</summary>
| Severity | ID | Package or location | Fixed in | Title |
</details>

[Run summary](<run url>) · oss-security-workflows `<workflow sha 7>`
```

### D7. Gates, exclusions and defaults

Grammar and semantics are in the reporting spec; the shared code is
`.github/actions/lib/gate.jq` and `.github/actions/lib/exclusions.sh`. Default gates and why:

| Gate | Default | Reason |
|---|---|---|
| `sca-fail-on` | `HIGH\|fixed` | A fix exists, so the gate asks for an upgrade, not a rewrite. |
| `licences-fail-on` | `HIGH` | Only denied licences fail; missing licence data is `LOW`. |
| `sast-fail-on` | `HIGH` | Our rules mark injection and deserialisation `HIGH`; weak hashes stay `MEDIUM`. |
| `secrets-fail-on` | `HIGH` | Every secret is `CRITICAL`, so any secret fails. |
| `iac-fail-on` | `HIGH` | Only curated high-risk checks fail; the long tail is reported. |
| `workflow-lint-fail-on` | `HIGH` | zizmor `high` covers injection and dangerous triggers. |
| `container-scan-fail-on` | `CRITICAL\|fixed` | Base images carry unfixable noise; fixable Criticals have no excuse. This is looser than an admission policy that counts every Critical (as `oss-platform`'s does); see below. |
| `dependency-review-fail-on` | `HIGH` | Stops a pull request adding a known High vulnerability. |
| `scorecard-fail-on` | empty | Posture is advice, not a merge blocker. |

`image-counts` holds every active finding per severity whatever its fix state, plus a `fixable`
object with the same keys for findings that have a fixed version:
`{"critical":1,"high":0,"medium":0,"low":0,"unknown":0,"fixable":{"critical":1,"high":0,"medium":0,"low":0,"unknown":0}}`.
An admission policy that denies any Critical can therefore deny an image this gate passed (an
unfixable Critical). Callers who deploy to such a platform should set
`container-scan-fail-on: CRITICAL`; the README's image scanning section says so, and the platform
can read whichever count it means on purpose.

Exclusions are limited to 366 days so every exception is revisited. Malformed exclusions fail
`Plan` (fail fast) rather than being ignored.

### D8. SCA: syft SBOM then grype, no repository code

`.github/actions/syft` runs `syft scan dir:<wd>`, writing `-o syft-json=…` and
`-o cyclonedx-json@1.6=…` in one run; with `licences: true` it sets
`SYFT_PYTHON_SEARCH_REMOTE_LICENSES`, `SYFT_JAVASCRIPT_SEARCH_REMOTE_LICENSES` and
`SYFT_GOLANG_SEARCH_REMOTE_LICENSES` to `true`. `exclude-paths` entries are repository-relative,
while syft's exclusions are relative to its scan root, so each entry under `working-directory` is
rewritten relative to it (`services/api/tests` with `working-directory: services/api` becomes
`./tests/**`), entries outside it are dropped, and the reserved directory is always excluded.
syft records locations relative to the scan root with a leading `/`, so the syft and grype
normalisers strip that `/` and prefix `working-directory` to make every location
repository-relative.

`detect-lockfiles.sh` runs first and implements the coverage rules in the sca spec (TOML read
with `yq -p toml`; directories `.git`, `node_modules`, `.venv`, `venv`, `vendor` and
`__pycache__` pruned, and so are every `exclude-paths` entry and `.oss-security-workflows/`). A
manifest "declares dependencies" when the condition in the second column holds. A manifest is
resolved when one of the accepted lockfiles sits in its directory or an ancestor inside
`working-directory`. syft scans only `working-directory`, so when the nearest lockfile lies above it
(a workspace member scanned on its own, with the lockfile at the workspace root) the check fails
and names the directory to scan from instead of passing with an SBOM that misses the lockfile:

| Manifest | Declares dependencies when | Accepted lockfiles | Missing lockfile |
|---|---|---|---|
| `package.json` | any of `dependencies`, `devDependencies`, `optionalDependencies`, `peerDependencies` is non-empty | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock` | error |
| `pyproject.toml` | `[project].dependencies`, `[project].optional-dependencies` or `[dependency-groups]` is non-empty, or `[tool.poetry.dependencies]` names more than `python` | `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `requirements*.txt` | error |
| `Pipfile` | `[packages]` or `[dev-packages]` is non-empty | `Pipfile.lock` | error |
| `Gemfile` | it holds a `gem` line | `Gemfile.lock` | error |
| `composer.json` | `require` or `require-dev` names a package other than `php` and `ext-*` | `composer.lock` | error |
| `build.gradle`, `build.gradle.kts` | always | `gradle.lockfile` | warning |
| `pom.xml` | always | none (always warns) | warning |
| `Cargo.toml` | `[dependencies]` is non-empty | `Cargo.lock` | warning |
| `*.csproj` | it holds a `PackageReference` | `packages.lock.json` | warning |

The zero-package check (the SBOM holds no dependency packages) applies only when at least one
manifest that the check did not prune declares dependencies, so a manifest with no dependencies,
such as the clean SCA fixture, passes. Dependency packages are the SBOM's packages other than the
projects the manifests themselves name (`package.json` `name`, `pyproject.toml` `[project].name`
or `[tool.poetry].name`, `Cargo.toml` `[package].name`, `composer.json` `name`), compared after
lower-casing and treating `-`, `_` and `.` alike, because syft lists a lockfile's own project as a
package (spike S2).

`.github/actions/grype` runs `grype sbom:<syft.json> --by-cve -o json=…` with
`GRYPE_CHECK_FOR_APP_UPDATE=false` and `GRYPE_DB_CACHE_DIR=$RUNNER_TEMP/osw/grype-db`; grype
validates its database download itself. Its SARIF is derived from the normalised document (D6).
`.github/actions/grant` runs `grant check <syft.json> -c <policy> -o json -f … --dry-run`; the
default policy is `.github/actions/grant/default-policy.yaml` with `require-license: false`.

OSV-Scanner as the default engine was rejected because the plan names grype, grype also covers
images (one engine, one severity model), and OSV-Scanner arrives as an opt-in second opinion in
`add-optional-scanners`. A set-up hook that builds the project (for example a caller-provided
`.github/actions/setup-env` with uv and Python) was rejected for v1 because it runs untrusted
repository code inside a job that holds `pull-requests: write` and `security-events: write`.
ADR 009 ("Scan lockfiles only; never run repository code") records this; the README and FAQ
("Does my repository need a set-up hook?") tell callers that none is needed.

### D9. SAST: Opengrep with our own MIT rules

`.github/actions/opengrep` runs
`opengrep scan --config <rules>… --no-rewrite-rule-ids --json-output=… --sarif-output=… --exclude=/<p>… <wd>`
(flags confirmed in the Opengrep 2.0.0 CLI source; spike S2 confirms behaviour). Each
`exclude-paths` entry becomes `--exclude=/<entry>`, anchored at the project root, plus
`--exclude=/.oss-security-workflows`. Only local rule files are ever passed: `Plan` rejects
registry IDs and URLs in `sast-rules`, so no registry is contacted. `--disable-version-check` is
not passed because Opengrep 2.0.0 lists it as unsupported and inert.

`--no-rewrite-rule-ids` keeps each `check_id` equal to the `id` written in the rule file, so
`sast-exclusions: python-weak-hash` matches, e2e expectations name plain IDs, and comments and
Code Scanning show readable IDs. IDs are then global, so before scanning the action reads every
rule file's IDs and fails, naming both files, when a caller rule's ID equals a default rule's ID
or two caller rules share an ID.

Opengrep's built-in ignore list (Context) is kept for callers: it is upstream's documented
behaviour, and a caller who wants `tests/`, `build/`, `vendor/` or `dist/` scanned adds a root
`.semgrepignore`, even an empty one, which replaces the list. The README and FAQ state the list
and the override, and the step summary says when the built-in list applied. This repository
commits its own root `.semgrepignore` (holding `.tools/` and `.render/`), which replaces the list,
so the e2e calls on `tests/fixtures/sast/*` scan their files; the self-scan still skips the
fixtures through `exclude-paths`. An e2e expectation fails when the planted SAST report is empty.

Rejected for the fixtures: moving them out of `tests/` (the self-scan exclusions and the sibling
change `add-optional-scanners` are keyed to `tests/fixtures/`, and the move would hide the same
trap from callers rather than document it); generating an ignore file passed with
`--semgrepignore-filename` (Opengrep reads that file name in the project root, so the action would
have to write into the caller's checkout and silently override upstream defaults).

Default rules live in
`.github/actions/opengrep/rules/<language>/<rule-id>.yaml`, written from scratch, each with
`metadata: {license: MIT, source: https://github.com/u-ways/oss-security-workflows, cwe, security-severity, references}`.
`security-severity` is a score string from 0.1 to 10.0, the form GitHub Code Scanning reads:
Opengrep 2.0.0 copies `metadata.security-severity` verbatim into the SARIF rule's `properties`
(`src/osemgrep/reporting/Sarif_output.ml`), and Code Scanning treats any value that is not a
number in that range as no security severity. Our rules use `8.0` for HIGH, `5.5` for MEDIUM and
`3.0` for LOW. `.github/actions/lib/cvss.jq` maps a score to a level with Code Scanning's
thresholds (9.0 or more `CRITICAL`, 7.0 `HIGH`, 4.0 `MEDIUM`, above 0 `LOW`, otherwise
`UNKNOWN`); the Opengrep normaliser falls back to the rule's `ERROR`, `WARNING` or `INFO` level
when a rule has no valid score. `add-optional-scanners` reuses the same helper for OSV-Scanner
and CodeQL scores.

| Language | Rule IDs (severity) |
|---|---|
| Python | `python-subprocess-shell-true` (HIGH), `python-os-system-dynamic` (HIGH), `python-eval-exec-dynamic` (HIGH), `python-pickle-load` (HIGH), `python-yaml-unsafe-load` (HIGH), `python-sql-string-format` (HIGH), `python-jwt-verify-disabled` (HIGH), `python-requests-verify-false` (MEDIUM), `python-weak-hash` (MEDIUM), `python-cors-wildcard-credentials` (MEDIUM), `python-tempfile-mktemp` (LOW) |
| JavaScript/TypeScript | `js-child-process-exec-dynamic` (HIGH), `js-eval-dynamic` (HIGH), `js-jwt-none-algorithm` (HIGH), `js-tls-reject-unauthorized-false` (MEDIUM), `js-dom-html-sink` (MEDIUM), `js-weak-hash` (MEDIUM) |
| Go | `go-exec-shell-dynamic` (HIGH), `go-sql-string-format` (HIGH), `go-tls-insecure-skip-verify` (MEDIUM), `go-weak-hash` (MEDIUM) |
| Shell | `bash-curl-pipe-shell` (HIGH), `bash-eval-dynamic` (MEDIUM) |

Test targets live in `tests/sast-rules/<language>/<rule-id>.<ext>` with `ruleid:` and `ok:`
annotations; `just test-rules` stages each rule beside its target in a temporary directory and
runs `opengrep scan --test --no-rewrite-rule-ids` there, which is independent of how Opengrep
pairs rules and targets.
`docs/SAST_RULES.md` explains how to add a rule and the licence rule (never copy registry rules).

Rejected: the Semgrep registry and the archived Opengrep rules fork (licences above); vendoring
the MIT C/Java/Go sets now (they do not cover Python or JavaScript, the platform's languages; they
can be added later as vendored packs with their licence files).

### D10. Secrets: gitleaks CLI over tree and range

`.github/actions/gitleaks` writes a temporary config: `[extend] path = "<wd>/.gitleaks.toml"` when
that file exists, else `[extend] useDefault = true`, plus `[[allowlists]] paths` for the path
exclusions. It runs `gitleaks dir <wd>` and, per `secrets-history`, `gitleaks git` with
`--log-opts="<base>..<head> -- <wd>"` (`pull_request` and `pull_request_target`),
`"<before>..<after> -- <wd>"` (push), `-1 <head>` (new branch) or the whole history (`full`).
Under `changes`, any other event scans the working tree only. Both runs use `--redact`,
`--exit-code 0`, `--no-banner` and JSON reports. The secrets job checks out with
`fetch-depth: 0`.

- **Missing pull request head.** Before a pull request range the action runs
  `git cat-file -e <head>^{commit}`. On `pull_request_target` from a fork, `actions/checkout`
  fetches only the base repository's branches, so the head is missing: the action runs
  `git fetch --no-tags origin pull/<number>/head` without checking anything out, which only adds
  objects for gitleaks to read, and scans the whole history with a notice if that fetch fails.
  `add-optional-scanners` moves this range logic, unchanged, into a library that TruffleHog
  shares.
- **Missing range start.** Before a push range the action runs
  `git cat-file -e <before>^{commit}`. When the commit is missing (it was force-pushed away and
  `fetch-depth: 0` cannot fetch it), it scans `<merge-base of after and the default branch>..<after>`,
  or `-1 <after>` when there is no merge base, and writes a notice naming the range it used.
- **Deduplication.** The two runs are merged into one native document (`merge.jq`); when both
  runs report a secret, the finding from the git run is kept because it names the commit. A
  working-tree finding matches a git finding of the same file and rule at the same start line,
  or, when a later commit in the change moved the line, with the same entropy (`--redact` hides
  the value, but one value always has one entropy). Each git finding absorbs at most one
  working-tree finding, so a value repeated on another line stays a finding of its own. A pull
  request that adds the planted file therefore reports it once.
- **Fingerprints.** gitleaks' `dir` mode fingerprints are `<file>:<rule>:<line>` and its `git`
  mode fingerprints are `<commit>:<file>:<rule>:<line>`. The finding `id` is the fingerprint of
  the kept finding. Its own `dir` form and the `dir` fingerprint of the working-tree finding it
  absorbed are aliases, so one exclusion line in the current `dir` form covers the secret in
  both modes, even after its line moved. `docs/REPORTING.md` documents both forms.

The gitleaks GitHub Action was rejected because it needs a licence key for organisation accounts
and hides the binary.

### D11. IaC: checkov binary and hadolint

`.github/actions/checkov` installs the pinned `checkov_linux_X86_64.zip` through
`install-tool.sh` (S2 confirmed the archive holds one self-contained executable, `dist/checkov`)
and runs, from `working-directory`:

```bash
checkov -d . --skip-framework secrets github_actions --skip-path "<regex>" \
  -o json -o sarif --output-file-path "$out" --soft-fail --compact --quiet --skip-download
```

Run from the repository root with `-d <wd>`, checkov 3.4.5 doubled the directory in some paths
(S2), so it runs from `working-directory`, where JSON paths are `/<file>` and SARIF URIs `<file>`,
and both reports are rewritten to repository-relative paths by prefixing `working-directory`.
`--skip-path` entries are translated relative to `working-directory` as for syft. With
`--skip-download` S2 traced no outbound connection. checkov loads `.checkov.yaml` or
`.checkov.yml` from the directory it scans even with `--config-file`, and such a file can set
`external-checks-dir`, which imports Python from the repository; the action deletes both from the
throwaway checkout before the scan and names each in the document notes, so repository code never
runs (ADR 009). For the same reason syft and grype get an empty configuration file and hadolint
one with `ignored: []`, all written under `$RUNNER_TEMP`, so a `.syft.yaml`, `.grype.yaml` or
`.hadolint.yaml` in a pull request cannot hide findings without an expiry. The Helm and
Kustomize frameworks call `helm` and `kustomize` from `PATH`; when a `Chart.yaml` or
`kustomization.yaml` is found and the tool is missing, the action writes a notice naming the
framework that was skipped. Spike S2 confirms the archive layout, the flags, the frameworks on
the hosted runner, and whether the binary makes any outbound connection (traced with `strace`
on the workstation, because this build reserves the development server for `oss-platform`); any
it makes is turned off with the documented flag or variable.

| Alternative | Why not chosen |
|---|---|
| The official image `docker.io/bridgecrew/checkov` pinned by digest, run with `--network none` and a read-only mount | Stronger isolation, but it goes against the decision to run scanners as pinned binaries, and adds Docker Hub rate limits and a 188 MB compressed pull (3.4.6, amd64) to every IaC job. Kept as the fallback in ADR 002, with the 3.4.6 index digest, and exercised once in S2 so it is ready. |
| `pip install --require-hashes` from a lock in the action | Needs a Python toolchain and a resolver lock per checkov release; slowest to install. Second fallback. |

checkov 3.4.6 and the three releases after it ship no binary. If no release with a Linux binary
appears by 2027-01-11 (60 days after 3.4.5), or Renovate proposes a version that
`just pin-versions` cannot pin, the image fallback replaces the binary in an ADR 002 update.

The initial `severity-map.json` ranks `CKV_K8S_16`, `CKV_K8S_27` and `CKV_AWS_41` as CRITICAL and
`CKV_K8S_17`, `CKV_K8S_18`, `CKV_K8S_19`, `CKV_K8S_20`, `CKV_K8S_23`, `CKV_K8S_39`, `CKV_DOCKER_1`,
`CKV_DOCKER_8`, `CKV_AWS_20`, `CKV_AWS_24`, `CKV_AWS_25`, `CKV_AWS_46` and `CKV_AWS_57` as HIGH; a
unit test checks every ID against `checkov --list` output stored by spike S2.
`.github/actions/hadolint` lints discovered Dockerfiles with `--no-fail --format json`;
`severity-map.json` overrides `DL3002` to HIGH. hadolint sits in the IaC job because a
Dockerfile is configuration in the repository, while `container-scan` is about built images.

### D12. Workflow lint: zizmor and actionlint

`.github/actions/zizmor` runs `zizmor --format json-v1 --no-exit-codes <root>` with
`GH_TOKEN` set to the job token so online audits (impostor commits, known-vulnerable actions)
run. `.github/actions/actionlint` runs `actionlint -format '{{json .}}' -no-color <files>` with
the files in `<root>/.github/workflows/`, and uses the runner's `shellcheck` when present. Both
SARIF files are derived.

`<root>` is `workflow-lint-root`, a repository-relative path that is independent of
`working-directory`. zizmor 1.32 and later collect only `<root>/.github/workflows/` when `<root>`
is a git root, and walk the directory for workflows and action definitions otherwise. Fixtures
therefore keep their workflows at `<fixture>/.github/workflows/*.yml`, which both modes read, and
spike S2 records what zizmor 1.33.1 collects for a sub-directory root. If it collects anything
outside `.github/workflows/` and `action.y[a]ml` files, the action passes those files explicitly
instead of the directory.

### D13. Container scan: syft reads the image, no Docker login

`.github/actions/resolve-image` validates the reference (rules in the container-scan spec). For
`image-artifact` it downloads the artifact with `actions/download-artifact` (zipped or
unarchived), checks there is exactly one `.tar`, and reads the tar's metadata:

- **Image count.** The images are the entries of `manifest.json`; when the tar has only an OCI
  `index.json`, they are the platform image manifests reachable from it. Attestation manifests
  (platform `unknown/unknown`, or annotation `vnd.docker.reference.type: attestation-manifest`)
  are not images, so a BuildKit build with provenance still counts as one image.
- **`image-id`.** The ID Docker reports with `docker image inspect --format '{{.Id}}'` for the
  image after `docker load` of this tar on a daemon with the same image store. When the tar's
  `index.json` names the image by an OCI image index or Docker manifest list (the containerd image
  store, the Docker 29 default), it is that descriptor's digest. Otherwise it is the config digest
  from `manifest.json` (the classic store; both `<hex>.json` and `blobs/sha256/<hex>` layouts). A
  containerd-store image without attestations is named by a single manifest, and spike S3 settled
  the rule: `.Id` is the digest of whatever descriptor `index.json` names for the image. A tar
  written by the containerd store is one with an `index.json` and no legacy `repositories` file;
  a classic-store tar (Docker 25 and later) has both, and Docker before 25 wrote no `index.json`.
  So: containerd tar, the descriptor's digest; classic tar, the config digest. Stored metadata for
  every layout is in `tests/samples/resolve-image/`.
- **`image-config-digest`.** The scanned platform image's config digest, which does not depend on
  the image store.

It outputs `source` (`docker-archive:<path>` or `registry:<ref>`), `image-id` (empty for a
registry image, whose identity is `image-digest`) and `image-config-digest`.
`.github/actions/syft` in image mode sets `SYFT_REGISTRY_AUTH_AUTHORITY`,
`SYFT_REGISTRY_AUTH_USERNAME` and `SYFT_REGISTRY_AUTH_PASSWORD` only in its own step (from the
secrets, or `github.actor` and the job token for `ghcr.io`) and reads `image-digest` (registry
images) and the config digest from the syft JSON source metadata; a config digest that differs
from `resolve-image`'s fails the job. grype then scans that SBOM as `grype-image`. Reading the
registry directly avoids `docker login` writing credentials to disk and avoids loading untrusted
images into the daemon.

The README's scan-before-push example uploads the tar, calls `security.yml`, then in the push job
runs `docker load` and compares `docker image inspect --format '{{.Id}}'` with the `image-id`
output before pushing. Task 2.5 tells the `fastapi-app-template` change that this is the value
its `load-image` assertion should match.

### D14. Dependency review through the API

`.github/actions/dependency-review` calls
`gh api repos/{repo}/dependency-graph/compare/{base}...{head}` with the base and head commit SHAs
(branch names containing `/` answer 404, spike S3) and the job token, and normalises added
packages' vulnerabilities. A 403 is a notice, not a failure: GitHub answered a plain
`403 Forbidden` while this repository's dependency graph was off, and documents a 403 for private
repositories without the feature. Findings carry the manifest path as their location, so the job derives
SARIF like the others and holds the base set, including `security-events: write`.
`actions/dependency-review-action` was rejected because it brings its own comment, licence and
gate logic that would bypass the shared contract.

Dependency review is proven at unit level only, against stored API answers (a High advisory, a
moderate advisory, a 403 "not available" answer and a 500 error). An e2e call cannot fabricate a
dependency graph diff: only a pull request that really adds a vulnerable lockfile entry produces
one. The implementation pull request adds the planted SCA lockfiles, so its self-scan's
`dependency-review.scan.json` is recorded once in `docs/E2E_TESTS.md` as evidence. The compare
API did not list the manifests under `tests/fixtures/` for that pull request (only the added
`actions/checkout`), so the report held no findings; the unit tests remain the proof.

### D15. Scorecard CLI, not published

`.github/actions/scorecard` runs `scorecard --repo=github.com/<repo> --format=json --show-details`
with `GITHUB_AUTH_TOKEN` from `SCORECARD_TOKEN` or the job token, and maps check risk from
`.github/actions/scorecard/risk-map.json` (Dangerous-Workflow and Webhooks CRITICAL;
Binary-Artifacts, Branch-Protection, Code-Review, Dependency-Update-Tool, Maintained,
Signed-Releases, Token-Permissions and Vulnerabilities HIGH; Fuzzing, Packaging,
Pinned-Dependencies, SAST, SBOM and Security-Policy MEDIUM; CI-Tests, CII-Best-Practices,
Contributors and License LOW). A check scoring -1 (inconclusive, for example Branch-Protection
when the token cannot read the rules) is `UNKNOWN`, which no gate counts, and marked inconclusive
in its title. Scorecard 5.x
may score Branch-Protection from rulesets with a read token, so the design does not promise which
checks end inconclusive. Publishing results needs the workflow to live in the scanned repository
and `id-token: write`, so the Scorecard action and publishing were rejected.

The `scorecard` job holds `actions: read`, `contents: read` and `pull-requests: write`: it uploads
no SARIF in v1. Scorecard is proven at unit level against stored outputs (including a -1 check),
and by the weekly scheduled self-scan, whose first manual dispatch is recorded in
`docs/E2E_TESTS.md`; an e2e call on every pull request would spend API quota to re-score this
repository.

### D16. Repository layout

```text
.editorconfig  .gitattributes  .gitignore (.tools/, .render/)  .project-version (1)
.semgrepignore (replaces Opengrep's built-in ignore list, D9)
AGENTS.md  LICENSE  README.md  SECURITY.md  justfile  versions.json
.github/
  CODEOWNERS (* @u-ways)  PULL_REQUEST_TEMPLATE.md  release.yml  renovate.json  zizmor.yml
  rulesets/default-branch.json  rulesets/release-tags.json  rulesets/floating-tags.json
  workflows/security.yml  ci.yml  scheduled-security.yml  draft-release.yml  publish-release.yml
  actions/
    lib/            common.sh exclusions.sh paths.sh install-tool.sh gate.jq sarif.jq render.jq findings.jq cvss.jq
    plan-scans/     action.yml plan-scans.sh
    setup-tools/    action.yml
    syft/           action.yml syft.sh detect-lockfiles.sh
    grype/          action.yml grype.sh normalise.jq
    grant/          action.yml grant.sh normalise.jq default-policy.yaml
    opengrep/       action.yml opengrep.sh normalise.jq rules/<language>/*.yaml
    gitleaks/       action.yml gitleaks.sh normalise.jq
    checkov/        action.yml checkov.sh normalise.jq severity-map.json
    hadolint/       action.yml hadolint.sh normalise.jq severity-map.json
    zizmor/         action.yml zizmor.sh normalise.jq
    actionlint/     action.yml actionlint.sh normalise.jq
    dependency-review/ action.yml dependency-review.sh normalise.jq
    scorecard/      action.yml scorecard.sh normalise.jq risk-map.json
    resolve-image/  action.yml resolve-image.sh
    report-findings/ action.yml report-findings.sh comment.sh artifacts.sh
    enforce-gates/  action.yml enforce-gates.sh
    summarise-result/ action.yml summarise-result.sh
scripts/            install-tools.sh versions.sh draft-release.sh publish-release.sh
                    check-release-tags.sh rulesets.sh pin-docs.sh export-diagrams.sh
docs/               FAQ.md REPORTING.md SAST_RULES.md E2E_TESTS.md CONTRIBUTING.md RELEASING.md
  adr/              README.md AGENTS.md 000-…010-…
  diagrams/         security-workflow.drawio security-workflow.drawio.png
                    security-workflow.drawio.sha256 (SHA-256 of the .drawio the PNG was exported from)
tests/
  unit/             helpers.bash stubs/ *.bats
  samples/<tool>/   <case>.native.json [.native.sarif] <case>.golden.json <case>.golden.sarif
  sast-rules/<language>/<rule-id>.<ext>
  fixtures/<scan>/{planted,clean}/   for sca licences sast secrets iac workflow-lint container-scan
                    (workflow-lint fixtures keep workflows at <variant>/.github/workflows/*.yml)
  e2e/              expectations.json assert.sh
```

### D17. `security.yml` outline

```yaml
name: "Security"
on:
  workflow_call:
    inputs:        # 43 inputs, full list and descriptions in README "Reference"
      working-directory: { type: string, default: "." }
      exclude-paths:     { type: string, default: "" }
      artifact-slug:     { type: string, default: "" }
      artifact-retention-days: { type: number, default: 30 }
      post-pr-comment:   { type: boolean, default: true }
      upload-sarif:      { type: boolean, default: false }
      scan-in-merge-queue: { type: boolean, default: false }
      runs-on:           { type: string, default: "ubuntu-26.04" }
      timeout-minutes:   { type: number, default: 20 }
      sca / licences / sast / secrets / iac / workflow-lint / dependency-review: { type: boolean, default: true }
      scorecard:         { type: boolean, default: false }
      <scan>-fail-on / <scan>-exclusions for the nine scans (defaults in D7)
      sca-require-lockfiles: { type: boolean, default: true }
      licences-policy, sast-rules: { type: string, default: "" }
      sast-default-rules: { type: boolean, default: true }
      secrets-history:   { type: string, default: "changes" }
      workflow-lint-root: { type: string, default: "." }
      image, image-artifact: { type: string, default: "" }
    secrets: { REGISTRY_USERNAME, REGISTRY_PASSWORD, SCORECARD_TOKEN }   # all required: false
    outputs:
      results:             ${{ jobs.result.outputs.results }}
      image-id:            ${{ jobs.container-scan.outputs.image-id }}
      image-digest:        ${{ jobs.container-scan.outputs.image-digest }}
      image-config-digest: ${{ jobs.container-scan.outputs.image-config-digest }}
      image-counts:        ${{ jobs.container-scan.outputs.image-counts }}
      sbom-artifact:       ${{ jobs.sca.outputs.sbom-artifact }}
      image-sbom-artifact: ${{ jobs.container-scan.outputs.image-sbom-artifact }}
defaults:
  run:
    shell: bash
jobs:
  plan:     { permissions: {}, timeout-minutes: 5, steps: [reserve dir, checkout self, plan-scans] }
            # every actions/checkout step sets persist-credentials: false
  sca:      { needs: plan, if: ${{ fromJSON(needs.plan.outputs.run).sca }}, permissions: base,
              steps: [checkout caller, reserve dir, checkout self, syft, grype?, report, grant?, report, enforce-gates] }
  …one job per row of D2…
  result:   { needs: [plan, sca, sast, secrets, iac, workflow-lint, container-scan, dependency-review, scorecard],
              if: ${{ always() }}, permissions: {}, timeout-minutes: 5,
              steps: [checkout self, summarise-result with NEEDS=${{ toJSON(needs) }} and RUN=${{ needs.plan.outputs.run }}] }
```

Every job uses `runs-on: ${{ startsWith(inputs.runs-on, '[') && fromJSON(inputs.runs-on) || inputs.runs-on }}`.
Every expression reaches scripts through `env:` or `with:`, never inside `run:` text.

The file grows job by job so that every commit stays valid: task 4.4 writes the interface with
`plan`, `result` and the `results` output only, and each scan task then adds its job to
`result.needs`, its keys to Plan's `run` and `reasons`, and any workflow output it owns.
GitHub rejects a `needs` entry or output that names a missing job, so writing them early would
break `just check`. A static check asserts that `result.needs` equals the set of all other job
IDs.

### D18. Tests and CI

- **Unit (`just test-unit`)**: one bats file per script area (`plan-scans`, `exclusions`, `gate`,
  `cvss`, `slug`, `paths`, `install-tool`, `normalise-<tool>`, `sarif`, `render`, `artifacts`, `comment`,
  `enforce-gates`, `resolve-image`, `syft-image`, `detect-lockfiles`, `gitleaks-history`,
  `summarise-result`, `versions`, `releases`, `check-release-tags`, `rulesets`, `pin-docs`,
  `renovate`) plus `static-workflows.bats` and `docs.bats`.
  - `static-workflows.bats` (yq) checks SHA pins with version comments, permission sets with
    comments, timeouts, `${{` in `run:`, secrets placement, `persist-credentials: false` on every
    checkout in `security.yml`, `result.needs` equal to every other job ID, the shared `runs-on`
    expression on every job, no `id-token` on `scorecard`, and that every `run:` in `ci.yml`
    starts with `just `.
  - `docs.bats` checks that README tables equal the `security.yml` descriptions, the ADR index,
    the download-artifact v8 note on the SBOM outputs, and that
    `security-workflow.drawio.sha256` matches the current `.drawio` (the PNG is stale otherwise).
  - `gitleaks-history.bats` builds a temporary git repository (add a secret, then delete it) and
    runs the pinned gitleaks from `.tools/bin` with the computed `--log-opts`, offline.
  - `helpers.bash` provides `osw_run` (runs a script under `env -u` for every variable scripts
    read), assertions, a `GITHUB_OUTPUT` parser for `k=v` and heredoc forms, and golden
    comparison; `just update-golden` rewrites golden files for review in the diff.
- **Rule tests (`just test-rules`)**: D9.
- **Action tests (`ci.yml` job `action-tests`)**: composite actions run directly with
  `continue-on-error: true`, followed by `just assert-outcome` steps: gate breach and duplicate
  name (report and enforce actions on stored findings documents), digest mismatch
  (`setup-tools` with `OSW_VERSIONS_FILE` pointing at a tampered copy), and an invalid image
  reference (`resolve-image` with `image: ghcr.io/acme/api`).
- **Gate tests (`ci.yml` matrix job `gate-tests`, named "Gate tests")**: one entry per scan
  (`sca`, `licences`, `sast`, `secrets`, `iac`, `workflow-lint`, `container-scan`) runs that
  scan's real composite actions, report-findings and enforce-gates on its planted fixture with
  default gates, enforce-gates with `continue-on-error: true`. `just assert-gate-failure <scan>`
  then checks the outcome is `failure` and that the `errors` output names each expected tool and
  `<scan>-fail-on`. This is how the "Default gate on the planted …" scenarios are proven: a job
  calling a reusable workflow cannot use `continue-on-error`, so a failing e2e call would turn the
  pull request red. The `container-scan` entry needs the planted tar from `e2e-image-build`.
- **E2E (`ci.yml`)**: matrix jobs `e2e-planted` and `e2e-clean` over
  `[sca, licences, sast, secrets, iac, workflow-lint]` call `./.github/workflows/security.yml`
  with only that scan on, `working-directory: tests/fixtures/<scan>/<variant>`,
  `artifact-slug: e2e-<scan>-<variant>`, `post-pr-comment: false`, `scan-in-merge-queue: true`,
  and empty gates for planted. The `workflow-lint` entries also set
  `workflow-lint-root: tests/fixtures/workflow-lint/<variant>` through a matrix `include`, because
  that input, not `working-directory`, chooses what is linted. `e2e-image-build` runs
  `just build-e2e-images`, which builds both container fixtures, saves `e2e-image-planted.tar`
  and `e2e-image-clean.tar` as unarchived artifacts and outputs each image's
  `docker image inspect --format '{{.Id}}'`; `e2e-image-planted`, `e2e-image-clean` and
  `e2e-registry-image` call the workflow. Matrix calls cannot expose per-entry outputs, so
  assertions read artifacts; the image calls are separate jobs so their outputs can be compared.
  `e2e-assert` (`if: ${{ !cancelled() }}`) downloads `*.scan.e2e-*.json` and `*.sbom.e2e-*` with
  `merge-multiple: true` and runs `just assert-e2e`, which wraps `tests/e2e/assert.sh`, against
  `tests/e2e/expectations.json` and `toJSON(needs)`. Expectations that guard upstream traps: the
  planted SAST report is non-empty and has no finding on its `nosemgrep` line; the planted zizmor
  report holds `template-injection` at a path under the fixture; the planted secrets report holds
  exactly one finding; the clean SCA SBOM holds only the fixture's own projects.
- **Self-scan**: job `security` named `Security` calls the workflow with default gates,
  `exclude-paths: tests/fixtures, tests/samples, tests/sast-rules` and `upload-sarif: true`.
- **Aggregate**: job `checks` named `Checks` needs every job except `security`, runs
  `if: ${{ always() }}` and fails unless all succeeded. Rulesets require `Checks` and
  `Security / Result`.
- Triggers: `pull_request`, `merge_group`, `push` to `main`; top-level `permissions: {}`;
  concurrency cancels superseded pull request runs only.
- `scheduled-security.yml`: weekly (`cron: "17 5 * * 1"`) and `workflow_dispatch`, job `Security`
  with `scorecard: true` and `secrets-history: full`.
- **Verified offline only**: some behaviours cannot run live here (all three repositories are
  public, the build may not touch GHCR packages, there is no self-hosted runner, the build cannot
  open fork pull requests, and a personal repository has no merge queue). Each is proven by a unit test with stored answers or stubs, and
  `docs/E2E_TESTS.md` lists them: private GHCR pulls (stubbed syft: credentials chosen, 401 and
  403 hints), the dependency graph being unavailable (stored 403), Code Scanning being unavailable
  (stubbed upload outcome), comment 403 on forks (stubbed `gh`), Scorecard inconclusive checks
  (stored sample), merge-queue planning (synthetic event), fork pull request heads on
  `pull_request_target` (temporary clone with a stubbed fetch), and self-hosted labels (static
  check of the `runs-on` expression).
- **Dependabot**: should the dependency graph index the planted lockfiles (it did not list them
  for the implementation pull request), they would raise Dependabot alerts. Dependabot security
  updates stay off for this repository (Renovate owns updates and ignores test data), and alerts
  from `tests/fixtures/` are dismissed as test-only; `docs/E2E_TESTS.md` says so.

### D19. Release, settings and recipes

- `.project-version` holds `1`. `draft-release.yml` (push to `main`, `contents: write`,
  concurrency group `draft-release`) runs `just draft-release`. `.github/release.yml` lists
  "⬆️ Dependency updates" (label `dependencies`) before "🔧 Changed" (`*`).
- **Floating major tag (ADR 010).** The owner publishes with `just publish-release <tag>` from a
  workstation or the development machine. The recipe refuses a tag that is not `vX.Y.Z` or whose
  major differs from `.project-version` at the release commit, publishes the draft
  (`gh release edit <tag> --draft=false`), then force-pushes `v<major>` to the release commit with
  the owner's own git credentials (SSH, or HTTPS with a token that has the `workflow` scope). For
  an already published release it only re-points the tag, which is also the rollback path. When
  the push is refused, it prints GitHub's message and says which credential is missing.
  `publish-release.yml` (`release: published`, `permissions: contents: read`) runs
  `just check-release-tags "<tag>"`, which polls `git ls-remote` for up to 10 minutes and fails,
  naming `just publish-release <tag>`, when `v<major>` does not point at the release commit; a
  release published from the web UI therefore leaves a red run that says what to do. Logic lives
  in `scripts/draft-release.sh`, `scripts/publish-release.sh` and
  `scripts/check-release-tags.sh`, unit-tested with a stubbed `gh` and a temporary git
  repository with a bare remote.

  | Alternative | Why not chosen |
  |---|---|
  | Move the tag in `publish-release.yml` with the job token | Spike S4 found the job token accepted for tag moves, but the behaviour is undocumented and public projects report refusals when workflow files differ, which is almost every release here; a revoked permission would leave `v1` behind. |
  | A fine-grained token, or a GitHub App, with Contents and Workflows write, stored in a protected `release` environment and used by a job that checks out nothing | Works hands-off, but keeps a long-lived credential that can rewrite the workflow every caller runs. Revisit if the owner wants unattended releases. |

- Rulesets: `default-branch.json` ("Managed: Default branch", `~DEFAULT_BRANCH`, rules
  `deletion`, `non_fast_forward`, `required_linear_history`, `required_signatures`,
  `pull_request` with 0 approvals, `required_review_thread_resolution: true` and
  `allowed_merge_methods: ["squash"]`, `required_status_checks` strict with `Checks` and
  `Security / Result` on integration 15368; bypass actor `RepositoryRole` 5 in `pull_request`
  mode, so the owner can merge a stuck pull request but nobody pushes to `main` directly) and
  `release-tags.json` ("Managed: Release tags", `refs/tags/v*.*.*`, rules `deletion` and `update`)
  and `floating-tags.json` ("Managed: Floating major tags", `refs/tags/v*` excluding
  `refs/tags/v*.*.*`, rules `creation`, `deletion` and `update`, bypass actor `RepositoryRole` 5
  in `always` mode). S4 showed that a job token with `contents: write` can move tags, so without
  the floating-tags ruleset any workflow holding that permission could point `v1` at other code;
  with it, only the owner moves `v1`, through `just publish-release`.
  `scripts/rulesets.sh plan|apply` matches by name and needs an admin token.
- Renovate (`.github/renovate.json`, plain JSON so jq can validate it): `config:recommended`,
  GitHub Actions digest pinning with version comments, `minimumReleaseAge: "7 days"`,
  `internalChecksFilter: "strict"`, label `dependencies`, `ignorePaths` for test data, and a
  `jsonata` custom manager over `versions.json` (github-releases for tools, docker with digest for
  images). `minimumReleaseAge: "7 days"` is set both globally and in the package rules for the
  `versions.json` manager and for GitHub Actions, and a jq test checks both. Renovate cannot
  compute release asset digests, so the `Versions` CI job fails on its pull requests until
  `just pin-versions` runs; the RELEASING guide says so.
- `justfile` (`set shell := ["bash", "-euo", "pipefail", "-c"]`, `default: @just --list`)
  exports `PATH` with `.tools/bin` first, `OPENSPEC_TELEMETRY=0` and
  `OPENSPEC_NO_UPDATE_CHECK=1`, so every OpenSpec call, including `openspec validate` in CI, runs
  without telemetry or update checks. Recipes: `install-tools` (calls
  `scripts/install-tools.sh`), `lint-shell`, `format-shell`, `lint-workflows`, `test-unit`,
  `update-golden`, `test-rules`, `check-versions`, `verify-versions`, `pin-versions`,
  `validate-specs`, `check`, `build-e2e-images`, `assert-e2e`, `assert-outcome`,
  `assert-gate-failure`, `plan-rulesets`, `apply-rulesets`, `draft-release`, `publish-release`,
  `check-release-tags`, `pin-docs`, `export-diagrams`. `export-diagrams` runs the draw.io desktop
  CLI (`drawio -x -f png -e`, under `xvfb-run` on a headless machine) and rewrites the `.sha256`
  sidecar; draw.io is not needed by `just check`, which only compares the sidecar with the
  `.drawio` file. CONTRIBUTING documents both.
- Docs: README (pitch, diagram, quick start pinned by SHA with `# vX.Y.Z`, permissions, secrets,
  default gates, exclusions, merge queue, image scanning with scan-before-push, Reference tables,
  testing, design decisions, releasing, contributing), `docs/FAQ.md` (including "Does my
  repository need a set-up hook?", "Why is my tests/ directory not scanned by SAST?", "How do I
  download the SBOM?" and "Which image ID do I compare before pushing?"), guides listed in D16,
  `SECURITY.md`, `AGENTS.md`. ADRs (format: header table, Problem Statement, Decision, Reasons
  with an alternatives table, Consequences, Related documents; under 100 lines; self-contained):
  000 provide one reusable security workflow for every repository; 001 compose actions from the
  workflow's own commit; 002 run scanners as pinned, checksum-verified binaries; 003 expose one
  required Result check and skip scans in the merge queue; 004 gate on normalised findings with
  time-boxed exclusions; 005 grant least privilege per job; 006 ship our own MIT-licensed
  Opengrep rules; 007 write action logic in bash tested with bats; 008 scan one image per call
  from a registry or a same-run tar; 009 scan lockfiles only and never run repository code;
  010 move the floating major tag with the owner's credentials.

### D20. Spikes before building

Each spike runs on a throwaway branch `spike/add-security-workflow` in this repository (plus, for
S1 only, a throwaway branch in `u-ways/fastapi-app-template`), records evidence in the named ADR
or under `tests/samples/`, and deletes its temporary workflows before the implementation pull
request merges.

| Spike | Question | Evidence | Fallback |
|---|---|---|---|
| S1 | Does `job.workflow_repository`/`job.workflow_sha` resolve to this repository's commit in same-repository and cross-repository calls, and can a `permissions: {}` job check out this public repository and read the caller's visibility? | Context values and outcomes in ADR 001 | `@main` action refs (D1); for `permissions: {}` jobs, fetch the two scripts from `https://raw.githubusercontent.com/<repo>/<sha>/…`, or as last resort give `plan`/`result` `contents: read` and amend the spec |
| S2 | Do the pinned CLIs accept the planned flags and write the expected files? Opengrep 2.0.0: `scan`, outputs, `--exclude=/<path>`, `--test`, `nosemgrep`, `check_id` with and without `--no-rewrite-rule-ids`, and the built-in ignore list with and without a root `.semgrepignore` (a target under `tests/`). grype JSON output; syft licence and registry settings and its dir-source location format; grant on syft JSON; gitleaks fingerprints in `dir` and `git` modes; checkov binary archive layout, file paths, Helm and Kustomize frameworks on the hosted runner, and outbound connections (traced on the development server), plus one run of the fallback image; zizmor `json-v1` and what it collects for a git root and for a sub-directory root; hadolint JSON; actionlint JSON; Scorecard JSON; archive layouts for every tool; `checkov --list` | Native outputs stored as `tests/samples/<tool>/`; the exact command in each action's header comment | Opengrep 1.33.1; derive SARIF where a native SARIF run fails; checkov image by digest (ADR 002), then `pip install --require-hashes`; explicit zizmor file inputs |
| S3 | GitHub behaviours: `archive: false` + `overwrite: false` conflict and re-run classification fields; `download-artifact` pattern download of unarchived artifacts; SARIF `suppressions` and image locations in Code Scanning; compare API answers on public and unavailable repositories; push protection against the planted `generic-api-key` value; syft reading a public `ghcr.io` image with a job token that lacks `packages: read`. Image identity on `ubuntu-26.04`: the image store in use, then for a default `docker build` (with attestations) and a `--provenance=false --sbom=false` build of the planted fixture, record `docker image inspect --format '{{.Id}}'`, the saved tar's `index.json` and `manifest.json`, syft's `docker-archive` source metadata, and `.Id` after `docker load` on a second runner | Notes in `docs/E2E_TESTS.md` and ADR 004; stored tar metadata in `tests/samples/resolve-image/` | Drop suppressed results from uploaded SARIF; rewrite image SARIF locations to the Dockerfile path; build the secret fixture from a custom gitleaks rule; use the `ghcr.io` token only when the caller granted `packages: read` (else anonymous); settle the single-manifest `image-id` rule from the recorded `.Id` |
| S4 | Can the job token move a floating tag? Publish two throwaway pre-releases whose commits differ in a file under `.github/workflows/`, then move a throwaway tag from the first to the second with the job token (`contents: write`) through `git push --force` and through `PATCH /repos/{repo}/git/refs/tags/<tag>`; repeat with commits that differ only outside `.github/workflows/`. Delete the tags and releases afterwards | Outcomes and messages in ADR 010 | None needed: the owner's recipe (D19) is the design either way. If the job token is accepted in every case, ADR 010 records that and the recipe stays, because a later GitHub change could revoke it |

Outcomes (2026-12-01): S1 held for same-repository calls, including a caller that pinned the
workflow at an older commit by SHA, so no fallback was needed. Its cross-repository half was not
run: this build may not push to `u-ways/fastapi-app-template`, so that repository's first call of
`security.yml` after merge is the proof, with the D1 fallback ready in a patch release if it fails
(After merge in `tasks.md`). S2 ran on the workstation, as a non-root user in a clean environment,
because this build reserves the development server for `oss-platform`; it confirmed every flag
above, with two changes: checkov runs from `working-directory` (D11) and the zero-package check
counts dependency packages only (D8). S3 needed the suppression fallback (excluded results are left out of the
uploaded SARIF) and changed duplicate detection to a check after every upload (D6); it settled the
single-manifest `image-id` rule (D13). S4 found the job token accepted; the owner's recipe stays
(ADR 010).

## Risks / Trade-offs

- [`job.workflow_*` contexts are three months old] → spike S1 first; fallback D1; ADR 001 records
  the evidence. The cross-repository case is proven by the first `fastapi-app-template` call
  after merge, not before it.
- [Opengrep 2.0 is a rewrite without Python] → spike S2 and rule tests on every pull request;
  fallback pin 1.33.1.
- [Our SAST rules are narrow next to commercial rule sets] → stated in README and FAQ; callers add
  rules with `sast-rules`; CodeQL arrives as an option in `add-optional-scanners`.
- [checkov stopped attaching binaries after 3.4.5] → pinned to 3.4.5; the image fallback is
  exercised in S2 and replaces the binary by 2027-01-11 if no release with a binary appears (D11).
- [The checkov binary runs without the image's network isolation] → `--skip-download`, outbound
  connections traced in S2 and turned off; no credentials persist in the checkout.
- [Opengrep's built-in ignore list hides `tests/`, `build/`, `vendor/` and `dist/` from SAST] →
  kept as upstream behaviour, stated in the README, FAQ and step summary with the
  `.semgrepignore` override; this repository overrides it and an e2e expectation catches an empty
  planted report.
- [Docker's image store changes what an image ID is] → `image-id` follows the store that wrote the
  tar (D13), `image-config-digest` does not depend on it, and S3 settles the single-manifest case.
- [The grype database service is unavailable] → the job fails closed with a clear error; re-run
  is the remedy; no stale database is used.
- [Planted fixtures raise Dependabot alerts in this repository] → documented in
  `docs/E2E_TESTS.md`; Dependabot security updates stay off so no pull request targets the
  fixtures; alerts are dismissed as test-only; self-scan excludes fixtures by path.
- [Releases need the owner at a keyboard to move `v1`] → accepted (ADR 010); publishing is a
  human decision anyway, and `publish-release.yml` fails loudly when the tag was not moved.
- [Ten jobs cost billed minutes on private repositories] → toggles documented in the FAQ.
- [Comment noise on pull requests] → comments only when a tool has active findings.
- [Exclusions capped at 366 days may annoy callers] → deliberate; the error says how to renew.
- [Renovate cannot update digests] → `Versions` job fails loudly; `just pin-versions` fixes it.
- [Personal repository cannot use a merge queue] → `merge_group` code is exercised only by unit
  tests and callers in organisations; documented.
- [Strict required checks force branch updates before merge] → accepted for safety on `main`.

## Migration Plan

New repository, no existing callers. Rollout order:

1. Merge the spec pull request (this change) with `openspec validate --strict` green.
2. Implementation pull request: spikes S1 to S4 first, then the task groups; CI green, including
   the self-scan.
3. Apply the rulesets with `just apply-rulesets` as soon as `Checks` and `Security / Result` have
   passed on that pull request (GitHub only offers checks it has seen), then archive the change in
   the same pull request and merge it.
4. After merge: publish `v1.0.0` with `just publish-release v1.0.0` (which moves `v1`), run
   `just pin-docs` in a docs pull request, and ask the owner to install the Renovate app.
5. `fastapi-app-template` adopts `security.yml@<v1.0.0 sha> # v1.0.0`. That first call from
   another repository proves the cross-repository half of S1: its logs must show every job's
   checkout of this repository at the pinned SHA and `Result` passing. If it fails, the D1
   fallback ships in a patch release.

Rollback: callers pin SHAs, so a bad release affects only callers who move to it; revert on
`main`, publish the next patch, or point `v1` back at the previous release with
`just publish-release <previous tag>`.

## Open Questions

- Whether to cache the grype database between jobs once real run times are known (no spec change;
  the database is data verified by grype, not a binary).
- Whether to turn on GitHub's immutable releases setting after `v1.0.0` (repository setting only).
- When to add arm64 runner support (new entries in `versions.json`, no interface change).
