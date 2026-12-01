# oss-security-workflows

One reusable GitHub Actions workflow that gives any repository a complete
security scan with popular open-source scanners, and one `Result` check that a
ruleset can require.

- **SCA**: syft builds an SBOM of your lockfiles and grype finds known
  vulnerabilities in it; grant checks the licences.
- **SAST**: Opengrep with our own MIT-licensed rules, plus yours.
- **Secrets**: gitleaks over the working tree and the commits a change adds.
- **IaC**: checkov over Terraform, Kubernetes, Helm and Dockerfiles; hadolint
  for Dockerfiles.
- **Workflow lint**: zizmor and actionlint over your GitHub Actions.
- **Container scan**: syft and grype over one image, from a registry or a
  `docker save` tar from the same run.
- **Dependency review** of pull requests, and **OpenSSF Scorecard** on request.
- **Optional scanners**, each off until you turn it on: OSV-Scanner, CodeQL,
  TruffleHog, a ZAP API scan of your image, and a signed SBOM attestation.

Every scanner is a pinned binary verified by SHA-256 before it runs, and every
scanner reports the same way: a findings document, SARIF, a step summary, one
sticky pull request comment, a severity gate and time-boxed exclusions.

![The job graph: the caller job calls Plan, which runs the scan jobs, which Result summarises into the one required check](docs/diagrams/security-workflow.drawio.png)

The diagram's second page shows the reporting pipeline every scan job runs.
Edit [the .drawio](docs/diagrams/security-workflow.drawio), then run `just export-diagrams`.

## Quick start

<!-- unreleased:start -->
> [!NOTE]
> Until `v1.0.0` is published, pin `@main`. From then on, pin the release's full
> commit SHA with its version as a comment, as below, and let Renovate move it.
<!-- unreleased:end -->

```yaml
jobs:
  security:
    name: "Security"
    uses: u-ways/oss-security-workflows/.github/workflows/security.yml@main
    permissions:
      actions: read # list the run's artifacts for the duplicate-name check
      contents: read # check out the repository and read the dependency graph
      pull-requests: write # keep one sticky comment per tool on pull requests
      security-events: write # upload SARIF to Code Scanning
    secrets: # all optional: map only those you use, one by one, never `inherit`
      REGISTRY_USERNAME: ${{ secrets.REGISTRY_USERNAME }} # a private registry image
      REGISTRY_PASSWORD: ${{ secrets.REGISTRY_PASSWORD }}
      SCORECARD_TOKEN: ${{ secrets.SCORECARD_TOKEN }} # Scorecard checks the job token cannot read
```

Pinned form, once released:

```yaml
    uses: u-ways/oss-security-workflows/.github/workflows/security.yml@<commit-sha> # vX.Y.Z
```

Then require the check `Security / Result` (`<your job name> / Result`) in a
ruleset. `Result` needs every other job, so it is the only check you require.

## Permissions

Grant these four on the calling job. GitHub fails a run at start-up when any
job, even a skipped one, asks for more than the caller granted, so no job of
this workflow asks for more.

| Permission | Why |
|---|---|
| `actions: read` | List the run's artifacts to catch duplicate artifact names. |
| `contents: read` | Check out the repository and read the dependency graph. |
| `pull-requests: write` | Keep one sticky comment per tool on pull requests. |
| `security-events: write` | Upload SARIF to Code Scanning when `upload-sarif` is `true`. |
| `packages: read` | Only to scan, or run for the ZAP API scan, a private image on `ghcr.io`; the container scan and the `zap` job inherit it. |
| `id-token: write` | Only with `attest-sbom: true`, for the Sigstore signing certificate. Every job without a `permissions` block inherits it, including `container-scan` and `zap`, so make the attestation a separate call with every other scan off; `container-scan` still runs there, to produce the SBOM, and holds the grant. |
| `attestations: write` | Only with `attest-sbom: true`, to store the attestation. |

`Plan` and `Result` run with no permissions. The Scorecard job does not hold
`security-events: write`. See [ADR 005](docs/adr/005-grant-least-privilege-per-job.md).

## Secrets

Every secret is optional. Map the ones you need one by one; never use
`secrets: inherit`, which hands every secret of your repository to the workflow.

```yaml
    secrets:
      REGISTRY_USERNAME: ${{ secrets.REGISTRY_USERNAME }}
      REGISTRY_PASSWORD: ${{ secrets.REGISTRY_PASSWORD }}
```

## Paths

Every path input (`working-directory`, `exclude-paths`, `sast-rules`,
`licences-policy` and `workflow-lint-root`) is relative to the repository root,
never to `working-directory`. Paths may not contain `..`, a leading `/`, glob
characters or spaces. `.oss-security-workflows/` is reserved: each job checks
out this workflow's own commit there.

## Gates and exclusions

Each scan has a `<scan>-fail-on` gate and a `<scan>-exclusions` input of
`ID,YYYY-MM-DD[,reason]` lines that expire on their date and last at most 366
days. Invalid values fail `Plan` before any scan starts. See
[docs/REPORTING.md](docs/REPORTING.md) for the defaults, the `|fixed` filter and
the ID of each scan.

```yaml
    with:
      sca-exclusions: |
        # waiting for the upstream fix
        CVE-2026-1234,2027-01-31,waiting for upstream
      exclude-paths: tests/fixtures, docs
```

## Merge queues

Scans are skipped on `merge_group` events, because the pull request was already
scanned; `Plan` and `Result` still run, so `Result` passes. Set
`scan-in-merge-queue: true` to scan there too.

## Runners

`runs-on` takes a label or a JSON array of labels, for example
`'["self-hosted", "linux", "x64"]'`. Only Linux x86-64 runners are supported.
`Plan` does not validate `runs-on`, because it runs on the same expression: a
malformed JSON value fails at job set-up, before any step runs.

## Dependencies and licences (SCA)

The `sca` job builds an SBOM of `working-directory` with syft, straight from
your lockfiles, without running your code. grype scans it for known
vulnerabilities with a freshly downloaded database, and grant checks the
licences against a policy. The SBOM both tools evaluated is published.

Lockfile coverage: before trusting the SBOM, the job finds every dependency
manifest under `working-directory` and fails when one that declares dependencies
has no lockfile in its directory or above, or when declared dependencies
resolve to no packages. Set `sca-require-lockfiles: false` to only warn.
syft reads only `working-directory`, so a workspace member whose lockfile sits at
the workspace root fails the check when scanned on its own: set
`working-directory` to the workspace root, or commit a lockfile for the member.

| Manifest | Accepted lockfiles |
|---|---|
| `package.json` | `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock` |
| `pyproject.toml` | `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`, `requirements*.txt` |
| `Pipfile` | `Pipfile.lock` |
| `Gemfile` | `Gemfile.lock` |
| `composer.json` | `composer.lock` |
| `build.gradle`, `build.gradle.kts`, `pom.xml`, `Cargo.toml`, `*.csproj` | Warn only: transitive dependencies need a build (`gradle.lockfile`, `Cargo.lock` and `packages.lock.json` are read when present) |

`sca-fail-on` defaults to `HIGH|fixed`: a High or Critical vulnerability that
has a fixed version fails the scan. Exclude a vulnerability for a while by its
CVE or GHSA ID in `sca-exclusions`.

### SBOMs

The run uploads `syft.sbom[.<slug>].cdx.json` (CycloneDX 1.6) and
`syft.sbom[.<slug>].syft.json`, and the `sbom-artifact` output names the
CycloneDX one. Each is a single unarchived file, so download it with
`actions/download-artifact` v8 or later:

```yaml
  sbom:
    needs: security
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: ${{ needs.security.outputs.sbom-artifact }}
```

### Licences

grant checks every package's licence. The default policy allows 0BSD,
Apache-2.0, BlueOak-1.0.0, BSD-2-Clause, BSD-3-Clause, BSL-1.0, CC0-1.0,
CC-BY-4.0, EPL-2.0, ISC, LGPL-2.1 and LGPL-3.0 (only and or-later), MIT, MIT-0,
MPL-2.0, OFL-1.1, PSF-2.0, Python-2.0, Unicode-3.0, Unicode-DFS-2016, Unlicense,
X11 and Zlib, and denies every other licence. A denied licence is `HIGH`; a
package with no detected licence is `LOW`. With `licences: true`, syft looks up
licences from the Python, JavaScript and Go registries for lockfile entries that
carry none. Give your own grant policy with `licences-policy`, and exclude a
package by name or package URL in `licences-exclusions`.

## Dependency review

On `pull_request` events, the `dependency-review` job reads the dependency
graph diff between the pull request's base and head commits and reports every
advisory on a package the pull request adds. The default gate,
`dependency-review-fail-on: HIGH`, stops a pull request that adds a known High
vulnerability. When the dependency graph is not available on the repository the
review writes a notice and passes.

## Code (SAST)

The `sast` job runs Opengrep over `working-directory` with 23 rules written in
this repository and released under MIT, covering Python, JavaScript and
TypeScript, Go and shell (see [docs/SAST_RULES.md](docs/SAST_RULES.md)). They
are narrow next to commercial rule sets: add your own rule files with
`sast-rules`, one path per line, and turn the defaults off with
`sast-default-rules: false`. Registry rules and URLs are not accepted, so a scan
never depends on rules of unknown licence. Finding IDs are the rule IDs as
written, so `sast-exclusions` names them directly, for example
`python-weak-hash,2027-02-01`. Inline `# nosemgrep: <rule-id>` comments are
honoured, and the summary counts them.

> [!IMPORTANT]
> When your repository root has no `.semgrepignore`, Opengrep applies its
> built-in ignore list and skips `test/`, `tests/`, `testsuite/`, `build/`,
> `vendor/`, `dist/`, `node_modules/`, `.venv/`, `*_test.go` and minified files.
> A root `.semgrepignore`, even an empty one, replaces that list. The step
> summary says when the built-in list applied.

## Secret scanning

The `secrets` job runs gitleaks over the working tree of `working-directory`
and, with `secrets-history`, over commits:

| `secrets-history` | Commits scanned besides the working tree |
|---|---|
| `changes` (default) | On `pull_request` and `pull_request_target`, the pull request's commits (`<base>..<head>`, fetching a fork's head without checking it out); on `push`, the pushed commits (from the merge base with the default branch when the previous commit was force-pushed away, or the head alone for a new branch). Other events scan the working tree only. |
| `full` | The whole history. |
| `none` | None. |

A secret added and removed within the same change is still caught. gitleaks runs
with redaction, so no secret value reaches a log, report, SARIF file, summary
or comment. Every secret is `CRITICAL`, so the default gate fails on any.

Findings from the tree and the history are merged, one per secret, by file,
rule and line, or by the secret's entropy when a later commit moved its line. A
finding's ID is its gitleaks fingerprint: `<file>:<rule>:<line>` from the tree,
`<commit>:<file>:<rule>:<line>` from the history; the tree form of the line
where the secret is now is always an alias, so one exclusion line in that form
covers both:

```yaml
    with:
      secrets-exclusions: |
        config/example.env:generic-api-key:3,2027-03-01,documented example value
```

Your `.gitleaks.toml` in `working-directory` is used (extended with the path
exclusions), and a `.gitleaksignore` at the repository root is honoured as
gitleaks defines.

## Infrastructure code (IaC)

The `iac` job runs checkov over Terraform, Kubernetes manifests, Helm charts,
Kustomize overlays, Dockerfiles and the other frameworks it detects in
`working-directory`, from the pinned binary, with downloads from the vendor
platform turned off. Its secrets and GitHub Actions frameworks are off, because
gitleaks and zizmor own those. hadolint lints every `Dockerfile`,
`Dockerfile.*`, `*.Dockerfile` and `Containerfile`.

checkov reports no severity without a vendor account, so a curated map in
`.github/actions/checkov/severity-map.json` sets it: `CKV_K8S_16`, `CKV_K8S_27`, `CKV_AWS_41` are CRITICAL;
`CKV_K8S_17`, `CKV_K8S_18`, `CKV_K8S_19`, `CKV_K8S_20`, `CKV_K8S_23`, `CKV_K8S_39`, `CKV_DOCKER_1`, `CKV_DOCKER_8`, `CKV_AWS_20`, `CKV_AWS_24`, `CKV_AWS_25`, `CKV_AWS_46`, `CKV_AWS_57` are HIGH; every other failed check is MEDIUM. With the default
`iac-fail-on: HIGH`, only the curated high-risk checks fail the scan and the long
tail is reported. hadolint's `error` is HIGH, `warning` MEDIUM and `info` and
`style` LOW, except `DL3002` (the last user is root), which is HIGH.

Helm and Kustomize need `helm` and `kustomize` (or `kubectl`) on `PATH`; when a
chart or overlay is found without them, the job writes a notice that the
framework was skipped. Inline skips work as each tool defines them
(`# checkov:skip=CKV_K8S_16:reason`, `# hadolint ignore=DL3008`), and
`iac-exclusions` takes checkov check IDs and hadolint rule IDs with a date.
Configuration files in your repository are not used: `.hadolint.yaml` is
ignored, and `.checkov.yaml` and `.checkov.yml` are deleted from the job's
checkout before checkov runs, because they can load external checks, which
would run repository code. syft and grype ignore `.syft.yaml` and `.grype.yaml`
the same way; the report notes name every file that was ignored.

## Workflows (workflow lint)

The `workflow-lint` job audits your GitHub Actions with zizmor (template
injection, dangerous triggers, unpinned actions, excessive permissions, known
vulnerable actions through its online audits with the job token) and checks
them with actionlint (syntax, expressions, and shell scripts through the runner's
shellcheck).

`workflow-lint-root`, not `working-directory`, chooses what both tools lint: the
workflows in `<workflow-lint-root>/.github/workflows/`, and for zizmor the
actions under that root. It defaults to the repository root, which is where
GitHub runs workflows from, so most callers never set it. When no workflow
exists there, both tools say so and pass.

zizmor's `high` is HIGH, `medium` MEDIUM, and `low` and `informational` LOW.
actionlint's `credentials` findings are HIGH, `shellcheck` and `pyflakes`
findings LOW, and every other kind MEDIUM. With the default
`workflow-lint-fail-on: HIGH`, template injection and unpinned actions fail the
scan. Inline `# zizmor: ignore[<audit>]` comments and your `.github/zizmor.yml`
and `.github/actionlint.yaml` apply; `workflow-lint-exclusions` takes zizmor
audit IDs and actionlint kinds with a date.

## Scanning images

The `container-scan` job scans one image per call with syft and grype, and runs
only when you set `image` or `image-artifact`:

- `image`: a registry image with a tag, a sha256 digest or both, for example
  `ghcr.io/owner/app:1.2.3`. The workflow never assumes `latest`.
- `image-artifact`: an artifact from the same run that holds one tar written by
  `docker save`, with one image, so you can scan before you push.

syft reads the image directly, never through Docker. For a private image on
`ghcr.io`, grant `packages: read` on the calling job: the container scan job
inherits it. For another registry, map `REGISTRY_USERNAME` and
`REGISTRY_PASSWORD`; they reach only syft's step.

Scan before you push, then check you push what was scanned:

```yaml
jobs:
  build:
    runs-on: ubuntu-26.04
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - run: |
          docker build -t ghcr.io/owner/app:1.2.3 .
          docker save -o app.tar ghcr.io/owner/app:1.2.3
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        with:
          path: app.tar
          archive: false

  security:
    needs: build
    uses: u-ways/oss-security-workflows/.github/workflows/security.yml@<sha> # vX.Y.Z
    permissions:
      actions: read
      contents: read
      pull-requests: write
      security-events: write
    with:
      image-artifact: app.tar
      image: ghcr.io/owner/app:1.2.3

  push:
    needs: security
    runs-on: ubuntu-26.04
    permissions:
      packages: write
    steps:
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: app.tar
      - env:
          SCANNED_ID: ${{ needs.security.outputs.image-id }}
        run: |
          docker load -i app.tar
          [ "$(docker image inspect --format '{{.Id}}' ghcr.io/owner/app:1.2.3)" = "$SCANNED_ID" ]
          # log in and push here
```

`image-id` is the ID `docker image inspect --format '{{.Id}}'` reports after
`docker load` of the tar under the image store that wrote it: under the
containerd store (the Docker 29 default) the digest of the image index or
manifest, under the classic store the config digest. `image-config-digest` is
the same under both stores, and `image-digest` holds a registry image's
manifest digest.

`image-counts` holds every active finding per severity whatever its fix state,
plus a `fixable` object with the same keys for findings that have a fixed
version. The default gate, `container-scan-fail-on: CRITICAL|fixed`, fails only
on fixable Criticals, because base images carry unfixable noise. If you deploy
to a platform whose admission policy denies any Critical, set
`container-scan-fail-on: CRITICAL` so the scan fails where the platform would.

## Repository posture (Scorecard)

With `scorecard: true`, the `scorecard` job runs the OpenSSF Scorecard CLI
against the repository's default branch, on public repositories only (a private
or internal repository skips it with "runs only on public repositories"). Every
check that scores below 10 becomes a finding with the check's documented risk as
its severity: Dangerous-Workflow and Webhooks are CRITICAL; Binary-Artifacts,
Branch-Protection, Code-Review, Dependency-Update-Tool, Maintained,
Signed-Releases, Token-Permissions and Vulnerabilities HIGH; Fuzzing, Packaging,
Pinned-Dependencies, SAST, SBOM and Security-Policy MEDIUM; CI-Tests,
CII-Best-Practices, Contributors and License LOW. A check Scorecard could not
score with the token it had (-1) is UNKNOWN and marked inconclusive, so it never
fails a gate, even `scorecard-fail-on: LOW`.

`scorecard-fail-on` defaults to empty: posture is advice, not a merge blocker.
Scorecard uses `SCORECARD_TOKEN` when you map it, for checks the job token cannot
read, and the job token otherwise. Results are not published to the OpenSSF API,
and the job holds no `security-events` or `id-token` permission. Each run
re-scores the repository against the GitHub API, so run it on a schedule rather
than on every pull request.

This repository's own `scheduled-security.yml` runs every Monday at 05:17 UTC
and on demand: every default scan, Scorecard, the whole secrets history, and
SARIF uploaded to Code Scanning.

## Optional scanners

Five more jobs give a second opinion where one engine is known to miss things,
or sign what an image holds. Each is off until you turn it on, reports through
the same contract as the default scanners (findings document, SARIF where a file
location exists, summary, comment, `<scan>-fail-on` gate and `<scan>-exclusions`),
and shows as its own row in `Result`. See
[docs/OPTIONAL_SCANNERS.md](docs/OPTIONAL_SCANNERS.md) for what each adds, its
permissions, runtime and licence terms.

| Input | Adds |
|---|---|
| `osv-scanner: true` | OSV-Scanner checks the exact versions in your lockfiles against OSV, including malicious-package advisories (`MAL-`, always `CRITICAL`). It resolves and builds nothing, and `sca-exclusions` apply to it too. |
| `trufflehog: true` | TruffleHog over the commits the secrets scan reads, asking each issuer whether a found credential is live. It reports verified secrets by default and keeps no secret value in any log or report. |
| `zap: true` | An OWASP ZAP API scan of your image, run as a container on an internal network with no route out. For an app built from `fastapi-app-template`, add `zap-container-env: AUTH_ENABLED=false`; ZAP then reaches every endpoint without credentials. |
| `attest-sbom: true` | Signs the container scan's image SBOM against the digest in `image` with `actions/attest`, only on `push`, `release`, `schedule` and `workflow_dispatch` events. Grant `id-token: write` and `attestations: write` on that call only. A caller that scans before pushing attests in a second call after the push, with `image: <repository>@<pushed digest>` and every default scan off. |
| `codeql: true` | CodeQL from the pinned bundle in build mode `none`, for `actions`, `c-cpp`, `javascript-typescript`, `python` and `ruby`, on public repositories with an OSI-approved licence, as the CodeQL terms require. |

```yaml
    with:
      osv-scanner: true
```

## Reference

The tables repeat the descriptions in `security.yml` word for word.

### Inputs

| Input | Type | Default | Description |
|---|---|---|---|
| `working-directory` | string | `.` | The directory to scan, relative to the repository root. SCA, licences, SAST, secrets and IaC scan only this directory. |
| `exclude-paths` | string | empty | Repository-relative path prefixes to leave out of every scan, separated by new lines or commas. Findings under them are reported as excluded by path. |
| `artifact-slug` | string | empty | A suffix for every artifact name, needed when one workflow run calls this workflow more than once. It is lower-cased and reduced to letters, digits, dots, underscores and hyphens. |
| `artifact-retention-days` | number | `30` | How many days to keep the report and SBOM artifacts, from 1 to 90. |
| `post-pr-comment` | boolean | `true` | Whether to keep one sticky comment per tool on pull requests while that tool has active findings. |
| `upload-sarif` | boolean | `false` | Whether to upload the SARIF reports to GitHub Code Scanning. Excluded findings are left out of the upload. |
| `scan-in-merge-queue` | boolean | `false` | Whether to run the scans on merge_group events. By default they are skipped there, because the pull request was already scanned. |
| `runs-on` | string | `ubuntu-26.04` | The runner for every job: a label, or a JSON array of labels such as ["self-hosted", "linux", "x64"]. Only Linux x86-64 runners are supported. |
| `timeout-minutes` | number | `20` | The timeout of each scan job, in minutes. |
| `sca` | boolean | `true` | Whether to scan the dependencies in the repository's lockfiles for known vulnerabilities with syft and grype. |
| `licences` | boolean | `true` | Whether to check the licences of the repository's dependencies against a policy with grant. |
| `sast` | boolean | `true` | Whether to scan the code for insecure patterns with Opengrep. |
| `secrets` | boolean | `true` | Whether to scan the working tree and the changed commits for secrets with gitleaks. |
| `iac` | boolean | `true` | Whether to scan infrastructure as code, Kubernetes and Helm manifests and Dockerfiles with checkov and hadolint. |
| `workflow-lint` | boolean | `true` | Whether to lint the GitHub Actions workflows and actions with zizmor and actionlint. |
| `dependency-review` | boolean | `true` | Whether to review the dependencies a pull request adds against GitHub's advisory database. It runs on pull_request events only. |
| `scorecard` | boolean | `false` | Whether to run the OpenSSF Scorecard checks. They run on public repositories only. |
| `sca-fail-on` | string | `HIGH\|fixed` | The lowest severity of dependency vulnerability that fails the scan: CRITICAL, HIGH, MEDIUM or LOW, with \|fixed to count only vulnerabilities that have a fix, or empty to report only. |
| `licences-fail-on` | string | `HIGH` | The lowest severity of licence finding that fails the scan: CRITICAL, HIGH, MEDIUM or LOW, or empty to report only. Denied licences are HIGH and missing licences LOW. |
| `sast-fail-on` | string | `HIGH` | The lowest severity of code finding that fails the scan: CRITICAL, HIGH, MEDIUM or LOW, or empty to report only. |
| `secrets-fail-on` | string | `HIGH` | The lowest severity of secret finding that fails the scan: CRITICAL, HIGH, MEDIUM or LOW, or empty to report only. Every secret is CRITICAL. |
| `iac-fail-on` | string | `HIGH` | The lowest severity of infrastructure finding that fails the scan: CRITICAL, HIGH, MEDIUM or LOW, or empty to report only. |
| `workflow-lint-fail-on` | string | `HIGH` | The lowest severity of workflow finding that fails the scan: CRITICAL, HIGH, MEDIUM or LOW, or empty to report only. |
| `container-scan-fail-on` | string | `CRITICAL\|fixed` | The lowest severity of image vulnerability that fails the scan: CRITICAL, HIGH, MEDIUM or LOW, with \|fixed to count only vulnerabilities that have a fix, or empty to report only. |
| `dependency-review-fail-on` | string | `HIGH` | The lowest severity of advisory on an added dependency that fails the review: CRITICAL, HIGH, MEDIUM or LOW, or empty to report only. |
| `scorecard-fail-on` | string | empty | The lowest risk of a Scorecard check below the top score that fails the scan: CRITICAL, HIGH, MEDIUM or LOW, or empty to report only. |
| `sca-exclusions` | string | empty | Time-boxed exclusions for dependency vulnerabilities, one ID,YYYY-MM-DD[,reason] per line, where the ID is a CVE, GHSA or other vulnerability ID. Each lasts until the day before its date, for at most 366 days. |
| `licences-exclusions` | string | empty | Time-boxed exclusions for licence findings, one ID,YYYY-MM-DD[,reason] per line, where the ID is a package name or package URL. Each lasts until the day before its date, for at most 366 days. |
| `sast-exclusions` | string | empty | Time-boxed exclusions for code findings, one ID,YYYY-MM-DD[,reason] per line, where the ID is a rule ID. Each lasts until the day before its date, for at most 366 days. |
| `secrets-exclusions` | string | empty | Time-boxed exclusions for secrets, one ID,YYYY-MM-DD[,reason] per line, where the ID is a gitleaks fingerprint. Each lasts until the day before its date, for at most 366 days. |
| `iac-exclusions` | string | empty | Time-boxed exclusions for infrastructure findings, one ID,YYYY-MM-DD[,reason] per line, where the ID is a checkov check ID or a hadolint rule ID. Each lasts until the day before its date, for at most 366 days. |
| `workflow-lint-exclusions` | string | empty | Time-boxed exclusions for workflow findings, one ID,YYYY-MM-DD[,reason] per line, where the ID is a zizmor audit ID or an actionlint kind. Each lasts until the day before its date, for at most 366 days. |
| `container-scan-exclusions` | string | empty | Time-boxed exclusions for image vulnerabilities, one ID,YYYY-MM-DD[,reason] per line, where the ID is a CVE, GHSA or other vulnerability ID. Each lasts until the day before its date, for at most 366 days. |
| `dependency-review-exclusions` | string | empty | Time-boxed exclusions for dependency review findings, one ID,YYYY-MM-DD[,reason] per line, where the ID is a GHSA ID. Each lasts until the day before its date, for at most 366 days. |
| `scorecard-exclusions` | string | empty | Time-boxed exclusions for Scorecard findings, one ID,YYYY-MM-DD[,reason] per line, where the ID is a check name. Each lasts until the day before its date, for at most 366 days. |
| `sca-require-lockfiles` | boolean | `true` | Whether a manifest that declares dependencies without a lockfile, or declared dependencies that resolve to no packages, fail the SCA scan. When false they only warn. |
| `licences-policy` | string | empty | A grant policy file, relative to the repository root, that replaces the built-in licence policy. |
| `sast-rules` | string | empty | Opengrep rule files or directories, relative to the repository root, one per line, that run in addition to the default rules. Registry rules and URLs are not accepted. |
| `sast-default-rules` | boolean | `true` | Whether to run this workflow's default Opengrep rules. |
| `secrets-history` | string | `changes` | Which commits to scan for secrets besides the working tree: changes (the commits a pull request or push adds), full (the whole history) or none. |
| `workflow-lint-root` | string | `.` | The directory whose .github/workflows/ and actions are linted, relative to the repository root. It is independent of working-directory. |
| `image` | string | empty | One container image to scan, with a tag, a sha256 digest or both, for example ghcr.io/owner/app:1.2.3. With image-artifact it names a tag inside the tar and must not carry a digest. |
| `image-artifact` | string | empty | The name of an artifact from this run holding one tar written by docker save with one image, to scan an image before it is pushed. |
| `osv-scanner` | boolean | `false` | Whether to check the exact package versions in the repository's lockfiles against OSV with OSV-Scanner, including malicious-package advisories. It resolves and builds nothing. |
| `osv-scanner-fail-on` | string | `HIGH\|fixed` | The lowest severity of OSV-Scanner finding that fails the scan: CRITICAL, HIGH, MEDIUM or LOW, with \|fixed to count only vulnerabilities that have a fix, or empty to report only. Malicious packages are CRITICAL and always count. |
| `osv-scanner-exclusions` | string | empty | Time-boxed exclusions for OSV-Scanner findings, one ID,YYYY-MM-DD[,reason] per line, where the ID is an OSV, GHSA, CVE or other vulnerability ID. The lines of sca-exclusions apply too. Each lasts until the day before its date, for at most 366 days. |
| `codeql` | boolean | `false` | Whether to analyse the code with CodeQL in build mode none, for actions, c-cpp, javascript-typescript, python and ruby. It runs only on public repositories with an OSI-approved licence, as the CodeQL terms require. |
| `codeql-languages` | string | empty | Comma-separated CodeQL languages to analyse, from actions, c-cpp, javascript-typescript, python and ruby, or empty to detect them from the tracked files in working-directory. Languages that need a build or run build tooling are not accepted. |
| `codeql-query-suite` | string | `default` | The CodeQL query suite: default, security-extended or security-and-quality. |
| `codeql-fail-on` | string | `HIGH` | The lowest severity of CodeQL finding that fails the scan: CRITICAL, HIGH, MEDIUM or LOW, or empty to report only. Results without a security severity are code-quality findings and never fail it. |
| `codeql-exclusions` | string | empty | Time-boxed exclusions for CodeQL findings, one ID,YYYY-MM-DD[,reason] per line, where the ID is a CodeQL rule ID such as py/command-line-injection. Each lasts until the day before its date, for at most 366 days. |
| `trufflehog` | boolean | `false` | Whether to scan the commits that the secrets scan reads with TruffleHog, which sends each candidate secret to its issuer to check that it is live. It reports verified secrets only, unless trufflehog-results says otherwise. |
| `trufflehog-results` | string | `verified` | Which TruffleHog results to report: verified (confirmed live by the issuer) or verified,unknown (also those whose check ended in an error). Unverified matches are never reported. |
| `trufflehog-config` | string | empty | A TruffleHog configuration file with custom detectors, relative to the repository root, or empty for the built-in detectors only. |
| `trufflehog-fail-on` | string | `HIGH` | The lowest severity of TruffleHog finding that fails the scan: CRITICAL, HIGH, MEDIUM or LOW, or empty to report only. Verified secrets are CRITICAL and unknown ones HIGH. |
| `trufflehog-exclusions` | string | empty | Time-boxed exclusions for TruffleHog findings, one ID,YYYY-MM-DD[,reason] per line, where the ID is a TruffleHog fingerprint TH- followed by 16 hexadecimal characters. Each lasts until the day before its date, for at most 366 days. |
| `zap` | boolean | `false` | Whether to run the image under test on an internal Docker network and scan its API with an OWASP ZAP API scan. It needs image or image-artifact, and sends no credentials to the app. |
| `zap-target-port` | number | `8080` | The port the app listens on inside the container, from 1 to 65535. The app must listen on 0.0.0.0. |
| `zap-openapi-path` | string | `/openapi.json` | The URL path of the app's OpenAPI document, which ZAP imports to find the endpoints. |
| `zap-ready-timeout-seconds` | number | `90` | How long to wait for the app to serve its OpenAPI document, from 10 to 600 seconds. |
| `zap-max-minutes` | number | `10` | The cap on ZAP's active scan, from 1 to 60 minutes. It plus 10, plus any zap-ready-timeout-seconds above 90 in whole minutes, must not exceed timeout-minutes. |
| `zap-container-env` | string | empty | Environment for the container under test, one NAME=value per line, such as AUTH_ENABLED=false. The values are not secret and must hold no credentials, because inputs are visible in the calling workflow. |
| `zap-fail-on` | string | `HIGH` | The lowest risk of ZAP alert that fails the scan: HIGH, MEDIUM or LOW, or empty to report only. ZAP never reports CRITICAL, so it is not accepted. |
| `zap-exclusions` | string | empty | Time-boxed exclusions for ZAP alerts, one ID,YYYY-MM-DD[,reason] per line, where the ID is a ZAP alert reference such as 10035-1 or a rule ID such as 90020. Each lasts until the day before its date, for at most 366 days. |
| `attest-sbom` | boolean | `false` | Whether to sign the container scan's image SBOM against the digest in image with actions/attest, only on push, release, schedule and workflow_dispatch events. It needs image with a sha256 digest, and id-token: write and attestations: write on the calling job. |

### Secrets

| Secret | Description |
|---|---|
| `REGISTRY_USERNAME` | The user name for reading a private image from a registry other than GitHub Container Registry. Pass it together with REGISTRY_PASSWORD. |
| `REGISTRY_PASSWORD` | The password or token for reading a private image from a registry other than GitHub Container Registry. Pass it together with REGISTRY_USERNAME. |
| `SCORECARD_TOKEN` | A token for the Scorecard checks the job token cannot read, such as Branch-Protection. The job token is used when it is not set. |

### Outputs

| Output | Description |
|---|---|
| `results` | The result of every scan as JSON keyed by scan job id, each with result (passed, failed or skipped) and detail. |
| `image-id` | For an image-artifact tar, the ID that docker image inspect reports after docker load of that tar under the image store that wrote it; compare it before pushing. Empty for a registry image. |
| `image-digest` | For a registry image, the manifest digest of the platform image that was scanned. Empty for a tar. |
| `image-config-digest` | The scanned platform image's config digest, the same under every image store. |
| `image-counts` | The image's active findings per severity as JSON, whatever their fix state, with a fixable object counting only those that have a fixed version. |
| `image-sbom-artifact` | The name of the image SBOM artifact (CycloneDX 1.6 JSON), empty when no image was scanned. It is one unarchived file, so download it with actions/download-artifact v8 or later. |
| `sbom-artifact` | The name of the repository SBOM artifact (CycloneDX 1.6 JSON), empty when SCA did not run. It is one unarchived file, so download it with actions/download-artifact v8 or later. |
| `sbom-attestation-id` | The ID of the image SBOM attestation, empty when none was made. |
| `sbom-attestation-url` | The URL of the image SBOM attestation, empty when none was made. |

## Testing

Every behaviour has a test that runs locally with `just check` or in CI:
offline bats unit tests for all action logic (with stored scanner outputs and
golden files), rule tests for the default Opengrep rules, action tests for the
failure paths, gate tests that run each real scanner on a planted fixture with
the default gate, end-to-end calls of `security.yml` on planted and clean
fixtures with assertions on the reports, and a self-scan of this repository with
the default gates. `e2e-attestation.yml` proves the SBOM attestation on every
push to `main`. See [docs/E2E_TESTS.md](docs/E2E_TESTS.md), including the
behaviours verified offline only.

## Design decisions

The decisions behind the design, with the alternatives that lost, are in
[docs/adr/](docs/adr/README.md): one reusable workflow, actions from the
workflow's own commit, pinned and checksum-verified binaries, one required
`Result` check, normalised findings with time-boxed exclusions, least privilege
per job, our own MIT-licensed SAST rules, bash and jq tested with bats, one image
per call, lockfiles only, the owner-moved major tag, CodeQL from the pinned
bundle, the ZAP target on an internal network, and SBOM attestations only when
asked.

## Releasing

Every merge to `main` drafts the next patch release; the owner publishes it with
`just publish-release vX.Y.Z`, which also moves the floating `v1` tag. See
[docs/RELEASING.md](docs/RELEASING.md).

## Documentation

- [docs/REPORTING.md](docs/REPORTING.md): the reporting contract.
- [docs/OPTIONAL_SCANNERS.md](docs/OPTIONAL_SCANNERS.md): the optional scanners.
- [docs/FAQ.md](docs/FAQ.md): questions callers ask.
- [docs/SAST_RULES.md](docs/SAST_RULES.md): the default rules and how to add one.
- [docs/E2E_TESTS.md](docs/E2E_TESTS.md): what the tests prove, and evidence.
- [docs/RELEASING.md](docs/RELEASING.md) and [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md).

## Contributing

Run `./scripts/install-tools.sh && .tools/bin/just check` on Linux x86-64; `just`
lists every recipe. See [docs/CONTRIBUTING.md](docs/CONTRIBUTING.md) and
[AGENTS.md](AGENTS.md) for the conventions.

## Licence

MIT. See [LICENSE](LICENSE).
