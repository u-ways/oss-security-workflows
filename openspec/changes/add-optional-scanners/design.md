# Design: add optional scanners

## Context

See `proposal.md` for why. This change builds on `add-security-workflow`, which is implemented and
archived first. This design uses its names as its design document fixes them (sections D1 to D20
there):

- **Composition.** Each job checks out `job.workflow_repository` at `job.workflow_sha` into
  `.oss-security-workflows/`, sparse to `.github/actions` plus the root files. Jobs run local
  actions from there. Action logic lives in bash and jq beside each `action.yml`, tested with
  bats. Every checkout sets `persist-credentials: false`.
- **Plan.** `.github/actions/plan-scans/plan-scans.sh` validates every input and outputs:
  - `run`: `{ "<job>": true|false }`
  - `reasons`, each a fixed sentence listed word for word in `docs/REPORTING.md`
  - `exclude-paths`, repository-relative and always including `.oss-security-workflows`
  - `image-ref`
  - `visibility`, from `gh api repos/{repo}` with metadata access only
- **Pins.** `versions.json` holds `tools.<name>` (`repository`, `version`, `asset`, `sha256`,
  `binary`, `version-command`, optional `tag`, `archive-path`, `url` or `install`) and
  `images.<name>` (`role`, `image`, `version`, `digest`). `.github/actions/lib/install-tool.sh
  <name> <bin-dir>` reads it, refuses anything but Linux x86-64, and never uses the Actions cache.
  `just check-versions`, `just verify-versions` (digests, and a 7-day minimum age) and
  `just pin-versions` guard it.
- **Reporting.** Each tool action writes its native report and a pre-exclusion findings document
  (`oss-security-workflows/findings/v1`) under `$RUNNER_TEMP/osw/<tool>/`. The job then calls
  `.github/actions/report-findings` once per tool. That action applies `exclude-paths` and the
  exclusions, stages `<tool>.scan[.<slug>].{json,sarif,native.json}` (`.sarif` only for tools that
  produce SARIF), uploads them, uploads SARIF under `<tool>[-<slug>]`, and writes the summary and
  sticky comment (`comment.sh`). The job's last step is `.github/actions/enforce-gates`. The
  shared libraries are `.github/actions/lib/{gate.jq, exclusions.sh, paths.sh, sarif.jq,
  render.jq, findings.jq, cvss.jq}`; `cvss.jq` maps a score string to a level with Code
  Scanning's thresholds (9.0, 7.0, 4.0, above 0) and already scores the base Opengrep rules.
  grant and Scorecard produce no SARIF, because their findings have no file location.
- **Images.** `.github/actions/resolve-image` validates the reference, downloads and inspects an
  `image-artifact` tar, and outputs `source` (`docker-archive:<path>` or `registry:<ref>`),
  `image-id` and `image-config-digest`. `.github/actions/syft` reads registries directly with
  credentials only in its own step. The container scan outputs `image-digest`, `image-id`,
  `image-config-digest`, `image-counts` and `image-sbom-artifact`
  (`syft-image.sbom[.<slug>].cdx.json`, CycloneDX 1.6).
- **Secrets range.** The gitleaks action scans the pull request range (on `pull_request` and
  `pull_request_target`, fetching a fork's missing head without checkout and falling back to the
  whole history if that fails), the pushed range, the head commit alone for a new branch, and,
  when a push's `before` is missing, the merge base with the default branch up to the head.
- **Result.** `.github/actions/summarise-result/summarise-result.sh` builds the `Result` table and
  the `results` output from `toJSON(needs)`, and fails when a planned job was skipped.
- **Tests and CI.**
  - `ci.yml` runs on `pull_request`, `merge_group` and `push` to `main`, with top-level
    `permissions: {}`, and every `run:` in it calls a `just` recipe. It holds the
    `action-tests` job (failure paths, asserted with `just assert-outcome`), the `gate-tests`
    matrix named "Gate tests" (each scan's real actions on its planted fixture with default
    gates, asserted with `just assert-gate-failure <scan>`), and the `e2e-planted`,
    `e2e-clean`, `e2e-image-*`, `e2e-registry-image` and `e2e-assert` jobs, with
    `tests/e2e/assert.sh` and `tests/e2e/expectations.json`. `e2e-assert` downloads
    `*.scan.e2e-*.json` and `*.sbom.e2e-*`. Stored native reports sit in
    `tests/samples/<tool>/`.
  - `ci.yml` also holds the self-scan job `Security`, with
    `exclude-paths: tests/fixtures, tests/samples, tests/sast-rules`, and the `Checks` aggregate,
    which today fails unless every needed job succeeded.
  - `scheduled-security.yml` runs weekly and on `workflow_dispatch` with `scorecard: true` and
    `secrets-history: full`.
- **Upkeep.** Renovate uses `.github/renovate.json`, with a `jsonata` manager over
  `versions.json` and a 7-day minimum release age. ADRs 000 to 010 exist, and the diagram is
  `docs/diagrams/security-workflow.drawio`.

Task 1.1 re-checks these names, and the five base requirements this change modifies, against the
archived base, in case its implementation moved one, and renames here, in the deltas and in
`tasks.md` if so.

Hard constraints from the project context:

- Scanners run as pinned, checksum-verified binaries, or images pinned by digest, inside our own
  composite actions. No vendor wrapper actions.
- Any other `uses:` is pinned to a full commit SHA with a `# vX.Y.Z` comment.
- Every new input is off by default.
- GitHub fails a whole run at start-up when any job, even a skipped one, asks for a permission the
  caller did not grant.
- A `workflow_dispatch` trigger only fires for a workflow file that exists on the default branch
  (GitHub docs, `workflow_dispatch` reference), so nothing new can be dispatched before it merges.

- Outcomes of the `add-security-workflow` spikes (2026-12-01) that this change inherits: duplicate
  artifact names are found by listing the run's artifacts after every upload, because an
  unarchived upload does not refuse an existing name; the SARIF uploaded to Code Scanning leaves
  out excluded and suppressed results, because Code Scanning ignores SARIF `suppressions`; a
  tar's `image-id` follows the store that wrote it (the `index.json` descriptor for the containerd
  store, the config digest for the classic store); and syft lists a lockfile's own project as a
  package. None changes a requirement this change modifies.

## Goals / Non-Goals

**Goals:**

- Each optional scanner is one switch, and behaves like a default scanner in reports, gates,
  exclusions, `Plan` and `Result`.
- No secret value from any scanner reaches a log, artifact, comment or Code Scanning, and tests
  prove it.
- No optional scanner builds or runs repository code, or repository build tooling, except ZAP.
  ZAP runs the caller's own image, isolated on an internal network.
- Every external fact the build relies on is either verified below (with its source and date) or
  checked by a spike task with a fallback.

**Non-Goals:**

- Replacing any default scanner. The optional scanners add a second opinion.
- Scanner configuration files of their own, apart from the TruffleHog detector file. Callers tune
  scanners only through inputs.
- CodeQL for languages that need a build or run build tooling, authenticated ZAP scans,
  multi-container ZAP targets, attestations stored in registries, and arm64 runners (the base
  supports Linux x86-64 only).

## Decisions

### D1. One job per optional scanner, named after its tool

The new jobs are `osv-scanner` ("OSV-Scanner"), `codeql` ("CodeQL"), `trufflehog` ("TruffleHog"),
`zap` ("ZAP API scan") and `attest-sbom` ("SBOM attestation"). Display names use sentence case,
like the base's "Container scan". Each scan job:

- needs `plan`
- runs in parallel with the default scan jobs
- uses the shared `runs-on` and `timeout-minutes`
- follows the base step order: check out the caller, reserve the directory, check out self, run
  the tool action, run `report-findings`, then `enforce-gates`

```yaml
codeql:
  name: "CodeQL"
  needs: plan
  if: ${{ fromJSON(needs.plan.outputs.run).codeql }}
```

Each switch, job, action directory, fixture directory and input prefix uses the tool name, so the
base rule "each scan has a `<scan>-fail-on` input" holds for every optional scan: `zap` has
`zap-fail-on` and `zap-exclusions` just as `trufflehog` has `trufflehog-fail-on`.

| Alternative | Why it lost |
|---|---|
| Add the tools to the `sca`, `sast`, `secrets` and `container-scan` jobs | CodeQL and ZAP would run in series after the default tools, doubling those jobs' runtime. The attestation's OIDC grant would sit in the job that handles the image. `Result` could not tell an optional engine's failure from a default one. |
| A separate reusable workflow for the optional scanners | Callers would need a second required check and a second pin, which breaks "one workflow, one `Result`". |
| Switch and job `zap-api-scan` with inputs `zap-api-scan-*` | Consistent, but names such as `zap-api-scan-ready-timeout-seconds` are long, and every other optional scan is named after its tool. Input names become a public contract at release, so the choice is made now. |

### D2. Permissions: explicit for the token-free scanners, inherited for image and OIDC work

`osv-scanner`, `codeql` and `trufflehog` declare the base set
(`actions: read`, `contents: read`, `pull-requests: write`, `security-events: write`), with a
comment on each line. None of them runs repository code or repository build tooling (D6).

`zap` declares no block, like `container-scan`, because it may need `packages: read` to pull from
GHCR. `attest-sbom` declares no block because it needs `id-token: write` and
`attestations: write`, which only opting-in callers grant. zizmor's `excessive-permissions` finding
on both jobs is ignored inline with that reason, as the base does for `container-scan`.

A job without a `permissions` block inherits everything the calling job grants. When a caller
grants `id-token: write` for the attestation, `container-scan` and `zap` also hold it. The
mitigations:

- ZAP's target container gets no runner environment, so it cannot reach the OIDC request token
  or URL, and the registry credentials are deleted before it starts.
- `attest-sbom` runs no repository code. It only downloads the SBOM artifact and calls
  `actions/attest`.
- The README Permissions section and the guide say so, and recommend making the attestation a
  separate call with every other scan off (D10), so no job that handles the image holds the grant.

| Alternative | Why it lost |
|---|---|
| Explicit `{id-token: write, attestations: write}` on `attest-sbom` | Every caller that never attests would fail at start-up. |
| Attest inside `container-scan` | It would add signing to the job that parses the untrusted image, and `Result` could not tell a signing failure from a scan failure. The inherited grant is the same either way, so the separate call is the real mitigation. |

### D3. Plan rules for the new inputs

`plan-scans.sh` gains one validation function per optional scanner, reported together with the
base errors in the same run.

| Rule | Error names |
|---|---|
| `osv-scanner-fail-on` uses the gate grammar and accepts `|fixed`; the list of inputs that accept `|fixed`, and its error text, gain `osv-scanner-fail-on` | `osv-scanner-fail-on` |
| `codeql-fail-on` and `trufflehog-fail-on` use the gate grammar without `|fixed` | the input |
| `zap-fail-on` is `HIGH`, `MEDIUM`, `LOW` or empty; `CRITICAL` is rejected with a hint to use `HIGH` | `zap-fail-on` |
| `osv-scanner-exclusions`, `codeql-exclusions`, `trufflehog-exclusions` and `zap-exclusions` use the base exclusion parser | the input and line |
| `codeql-languages` is a comma list drawn from `actions`, `c-cpp`, `javascript-typescript`, `python` and `ruby`; `csharp`, `java-kotlin` and `rust` are rejected as running repository build tooling (Gradle or Maven, dotnet restore or `build.rs`); `go` and `swift` as needing a build; anything else as unknown | `codeql-languages` and the value |
| `codeql-query-suite` is `default`, `security-extended` or `security-and-quality` | `codeql-query-suite` |
| With `codeql: true` on a public repository, the licence read in the same `gh api repos/{repo}` call as `visibility` must have an `spdx_id` on the OSI list in D7 | `codeql` and the detected ID |
| `trufflehog-results` is `verified` or `verified,unknown` | `trufflehog-results` |
| `trufflehog-config` follows the base repository path rule | `trufflehog-config` |
| `zap-target-port` is 1 to 65535; `zap-ready-timeout-seconds` is 10 to 600; `zap-max-minutes` is 1 to 60 | the input |
| With `zap: true`, `zap-max-minutes` + 10 ≤ `timeout-minutes` | `zap-max-minutes` and `timeout-minutes` |
| `zap-openapi-path` matches `^/[A-Za-z0-9._~/-]*$` | `zap-openapi-path` |
| `zap-container-env` lines match `^[A-Za-z_][A-Za-z0-9_]*=.*$`; blank and `#` lines are ignored; names may not start with `GITHUB_`, `RUNNER_` or `ACTIONS_` | `zap-container-env` and the line |
| `zap: true` needs `image` or `image-artifact` | `zap`, `image`, `image-artifact` |
| `attest-sbom: true` needs `image` with a `@sha256:` digest and forbids `image-artifact` | `attest-sbom`, `image`, `image-artifact` |

The ZAP budget: pulling and starting ZAP and the target takes up to about 3 minutes, the two
passive waits up to 5 and 2 minutes in the worst case but usually seconds, and reports under a
minute. Ten minutes of headroom over the active-scan cap keeps a slow scan inside the job timeout,
where a cancellation would show in `Result` as a failure rather than as a gate result. The defaults
(10 + 10 = 20) fit the base default `timeout-minutes` of 20.

Run decisions apply the base reasons in the base order: turned off, then merge queue (the four
optional scan jobs), then the job's own rule. `codeql` uses the base "runs only on public repositories"
rule. `attest-sbom` uses the new reason "runs only outside pull requests and the merge queue" for
`pull_request`, `pull_request_target` and `merge_group`. That reason wins over the merge-queue
reason, so `scan-in-merge-queue` never makes an attestation: `attest-sbom` signs rather than
scans, so the base rule for scan jobs in the merge queue does not cover it. The base lets later changes add
reasons; the new sentence goes into `docs/REPORTING.md`, where the base test checks every reason.
After review on PR #3, the rule became an allow-list: `attest-sbom` runs only on `push`,
`release`, `schedule` and `workflow_dispatch`. Every `pull_request*` event (`pull_request_review`
included) and `merge_group` keep the reason above; any other event, such as `workflow_run` or
`issue_comment`, which unreviewed changes can trigger, skips with "runs only on push, release,
schedule and workflow_dispatch events". The printed verify command gains `--source-ref` with the
caller's ref, and the guide tells deploy-time policies to keep it.

### D4. OSV-Scanner runs lockfile-exact with one JSON run

`.github/actions/osv-scanner/osv-scanner.sh` runs:

```bash
osv-scanner scan source --recursive --no-resolve --no-call-analysis=all \
  --config "${RUNNER_TEMP}/osw/osv-scanner/empty.toml" --format json \
  --output-file "${RUNNER_TEMP}/osw/osv-scanner/native.json" --verbosity warn "${WORKING_DIRECTORY}"
```

- `--no-resolve` stops transitive resolution of manifests, so there are no deps.dev calls and no
  guessed versions.
- `--no-call-analysis=all` stops Go and Rust call analysis, which loads packages and can run build
  scripts. `all` is accepted: at v2.7.1, `CreateCallAnalysisStates` in
  `cmd/osv-scanner/internal/helper/callanalysis_parser.go` turns every language off when `all` is
  in the disabled list.
- `--config` names an empty file, so `osv-scanner.toml` files in the repository are ignored. They
  would otherwise hide findings with no expiry and no report trail. The script lists any it finds
  in the summary notes.
- Exit codes come from the upstream docs (`docs/output.md`, "Return Codes", v2.7.1):
  - 0: no findings
  - 1: findings (the gate decides)
  - 128: no packages found, which is a warning and a note, and the job passes
  - anything else fails as a scanner error
- The native JSON is uploaded as `osv-scanner.scan[.<slug>].native.json`. The SARIF is derived
  with the base `lib/sarif.jq`, so its IDs equal the findings document by construction.

`normalise.jq` emits one finding per `results[].packages[].groups[]` entry:

- `id`: the first of `ids`. `aliases`: the rest of `ids` plus `aliases`, de-duplicated.
- `package`: `{name, version, type: ecosystem, purl, fixed_in}`. `location.path`: the lockfile
  path relative to the repository root.
- `severity`: from `max_severity` (a CVSS base score as a string) through the base
  `lib/cvss.jq`. When that is empty, the highest `database_specific.severity` among the group's
  vulnerabilities (`MODERATE` reads as `MEDIUM`). Otherwise `UNKNOWN`.
- `fixable`: true when any `affected[].ranges[].events[].fixed` exists for the package, and
  `fixed_in` lists those versions.
- `MAL-`: when any ID or alias starts with it, the finding is `CRITICAL` and its title starts with
  `Malicious package: `.

Exclusions: `merge-exclusions.sh` merges the active lines of `sca-exclusions` and
`osv-scanner-exclusions` into one list for `report-findings`. An ID in both inputs appears once,
and the `osv-scanner-exclusions` line wins, because it is the more specific choice. Each line
keeps the name of the input it came from, so the base expiry notice names the right input. The
base matcher already compares `id` and `aliases`. Each input is validated on its own in `Plan`,
so the base "ID listed twice in one input" rule still holds within each.

| Alternative | Why it lost |
|---|---|
| `google/osv-scanner-action` reusable workflows | A vendor wrapper. It uploads SARIF itself and cannot use our report, gates or exclusions. |
| A second run with `--format sarif` | Two network queries can disagree if the database updates between them. The help text it adds is not worth that. |
| Honour `osv-scanner.toml` `IgnoredVulns` | Hidden exclusions with no report trail break the time-boxed exclusion contract. |
| Leave transitive resolution on | Findings would depend on what deps.dev resolves today, not on what the repository pins. |
| Pass the union of both inputs as is | An ID in both would trip the base duplicate rule in the matcher, and notices could name the wrong input. |

### D5. Malicious packages always rank Critical

Any group with an ID or alias that starts with `MAL-` (OpenSSF malicious-packages data, served by
OSV) is `CRITICAL`. `lib/gate.jq` gains one generic rule: a finding whose title starts
`Malicious package: ` counts as blocking even when the gate has `|fixed`. The finding's own
`fixable` stays truthful. Because the base gate grammar says `|fixed` counts only findings with a
fixed version, the `reporting` delta modifies that requirement (D18). Verified on 2026-12-01 with
`POST https://api.osv.dev/v1/query`: `flatmap-stream` `0.1.1` (npm) returns `MAL-2025-20690`,
which has no CVSS and no aliases, next to `GHSA-9x64-5r7x-2q53` and `GHSA-mh6f-8j2x-4483`.

| Alternative | Why it lost |
|---|---|
| Trust the GHSA malware advisory severity | Many `MAL-` records have no GHSA twin and no score. They would be `UNKNOWN` and never gate. |
| Add a `tags` field to the findings schema | It changes the shared schema for one label. A title prefix reaches every view with no schema change. |
| Mark malicious findings `fixable: true` | That would make the report lie about fixes. |

### D6. CodeQL runs from the pinned CLI bundle, only for languages that run no repository tooling

The bundle is the `codeql-bundle` entry in `versions.json`:

- repository `github/codeql-action`, tag `codeql-bundle-v{version}`, version `2.27.6`
- asset `codeql-bundle-linux64.tar.zst`, 559 MB
- SHA-256 `ebdb5704296af9751b378a03b24fe1f7ede5727455905bb64a9a82939beb1b4b`
- `install: codeql-bundle`, a new `install-tool.sh` handler. It extracts the whole tree with
  `tar --zstd` into `<bin-dir>/../codeql-bundle-<version>/` and writes `<bin-dir>/codeql`, a
  two-line wrapper that runs `exec "<extract>/codeql/codeql" "$@"`. The launcher finds its
  distribution relative to its own real path, which a symlink can break; the wrapper keeps the
  real path and works the same in CI and under `.tools/bin` locally.
- version command `codeql version --format=terse`

**Languages.** Build mode `none` is not code-free for every language. GitHub's "CodeQL build
options for compiled languages" page (read 2026-12-01) says that for Java "CodeQL will attempt to
run Gradle or Maven to extract accurate dependency information", that for C# "CodeQL restores
dependencies" (a dotnet restore, which evaluates repository MSBuild files), and that for Rust
"CodeQL uses rust-analyzer to compile and run build scripts (`build.rs` files) and compile macro
code". Code running in the `codeql` job could rewrite the `.oss-security-workflows/` scripts that
`report-findings` and `enforce-gates` run later in the same job, and so turn `Result` green or
capture the job token. The accepted set is therefore:

| Language | Pack | Suites (`default` / `security-extended` / `security-and-quality`) |
|---|---|---|
| `actions` | `codeql/actions-queries` | `actions-code-scanning.qls` / `actions-security-extended.qls` / `actions-security-and-quality.qls` |
| `c-cpp` | `codeql/cpp-queries` | `cpp-…` (same three suffixes) |
| `javascript-typescript` | `codeql/javascript-queries` | `javascript-…` |
| `python` | `codeql/python-queries` | `python-…` |
| `ruby` | `codeql/ruby-queries` | `ruby-…` |

Every suite file above exists at the `codeql-cli/v2.27.6` tag of `github/codeql`, checked on
2026-12-01. `csharp`, `java-kotlin` and `rust` are rejected because they run repository build
tooling, and `go` and `swift` because they need a build.

**Paths.** The database source root is the repository root (the workspace), so every SARIF URI is
repository-relative, Code Scanning maps results to the right file, and `upload-sarif` can find
the files it fingerprints (`addFingerprints` in codeql-action v4.39.4 `upload-lib.ts` reads
`checkoutPath` plus the URI). `config.yml` holds:

- `paths: [<working-directory>]` when `working-directory` is not `.`
- `paths-ignore:` with one `<prefix>/**` entry per plan `exclude-paths` prefix, which always
  includes `.oss-security-workflows`

Both are repository-relative, like every base path input. Task 1.3 checks that `paths` and
`paths-ignore` restrict extraction for `python` and `actions`.

**Detection.** When `codeql-languages` is empty, `languages.sh` lists
`git ls-files -z -- <working-directory>`, drops files under any `exclude-paths` prefix, and maps
extensions:

| Extensions | CodeQL language |
|---|---|
| `.py`, `.pyi` | `python` |
| `.js`, `.jsx`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.mts`, `.cts`, `.vue` | `javascript-typescript` |
| `.rb`, `.erb`, `.gemspec` | `ruby` |
| `.c`, `.h`, `.cc`, `.cpp`, `.cxx`, `.hh`, `.hpp`, `.hxx` | `c-cpp` |
| `.go`, `.swift`, `.java`, `.kt`, `.kts`, `.cs`, `.rs` | skipped with a warning naming the language and the reason |

`actions` runs only when listed, because zizmor and actionlint already cover workflows by default.
Repository-wide linguist statistics (`gh api repos/{repo}/languages`) were rejected because they
ignore `working-directory` and `exclude-paths`, and count fixtures and vendored code.

**Commands.** `.github/actions/codeql/codeql.sh` runs one database per language:

```bash
codeql database create "${DB}/${lang}" --language="${lang}" --build-mode=none \
  --source-root="${GITHUB_WORKSPACE}" --codescanning-config="${RUNNER_TEMP}/osw/codeql/config.yml" \
  --threads=0 --overwrite
codeql database analyze "${DB}/${lang}" "${PACK}:codeql-suites/${SUITE}" \
  --format=sarif-latest --output="${RUNNER_TEMP}/osw/codeql/${lang}.sarif" \
  --sarif-category="codeql${SLUG:+-${SLUG}}/language:${lang}" --threads=0
```

When `database create` fails because CodeQL saw no source code for a language (exit code 32, to
confirm in task 1.3), that language is skipped with a summary note and the others continue. Any
other failure is a scanner error. A database cluster was rejected because one language without
sources fails the whole cluster.

A `jq -s` merge writes one native SARIF with one run per analysed language. `report-findings`
gains the input `sarif-category-from-runs` (default `false`). When it is `true`, the upload step
passes no `category`, so each run's `automationDetails.id` decides its category. Only CodeQL sets
it. The `reporting` delta modifies the base SARIF requirement to allow the `/language:` suffix
(D18).

**Results.** `normalise.jq` takes each result's severity from its rule's
`properties["security-severity"]` through `lib/cvss.jq`. Rules sit both in
`runs[].tool.driver.rules` and in `runs[].tool.extensions[].rules`, so a result is resolved by
`rule.toolComponent.index` and `rule.index`, falling back to `ruleId`. A rule without
`security-severity` gives `UNKNOWN`, with the title prefixed `Code quality: `. `id` is the rule ID,
`rule` repeats it, and `location` is the first physical location. `py/command-line-injection` has
`@security-severity 9.8` at v2.27.6, so the planted fixture is `CRITICAL`. The native SARIF is
uploaded as `codeql.scan[.<slug>].sarif`, and no `native.json` exists.

**Default setup.** Code Scanning rejects CodeQL SARIF uploaded by other means while CodeQL
default setup is on for the repository, so such a caller only sees an upload warning. The guide
and FAQ tell callers to turn default setup off before using `codeql` with `upload-sarif: true`.

| Alternative | Why it lost |
|---|---|
| `github/codeql-action/init` + `analyze`, pinned by SHA | The vendor's wrapper for the scanner. It uploads by default, prefers the runner's cached bundle to our pin, and owns its own reporting. |
| Per-language bundles (for example `codeql-bundle-python-linux64.tar.zst`, 111 MB) | Faster to download, but the codeql-action changelog for v4.39.x calls them experimental and still rolling out. Task 1.3 measures them. They replace the full bundle only if every accepted language passes. |
| `codeql-bundle-linux64.tar.gz` (696 MB, SHA-256 `89824352b54c92eaff54dfcd27cfada6cb579a4c09d6668eba01a32d5a63745d`) | Bigger. It is the fallback if `zstd` is missing on the runner image (task 1.3). |
| Accept `csharp`, `java-kotlin` and `rust` in build mode `none` | Their extraction runs Gradle or Maven, dotnet restore or `build.rs` in a job that holds `security-events: write` and runs our gate scripts afterwards. |
| Allow `autobuild` for Go | It runs the Go toolchain on repository code in the same job. |
| Later: create databases in a separate job with `permissions: {}`, upload them, and analyse in the reporting job | Would make the compiled languages safe, at the cost of a second job and large database artifacts. Recorded for a later change. |

### D7. CodeQL licence precondition, checked by the plan

The GitHub CodeQL Terms allow generating CodeQL databases "for or during automated analysis, CI,
or CD" only for an Open Source Codebase (one released under an OSI-approved licence) that is
hosted and maintained on GitHub.com. Source:
https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md, read 2026-12-01.

`plan-scans.sh` already calls `gh api repos/{repo}` for `visibility`. It reads
`.license.spdx_id` from the same response. A non-public repository skips `codeql` with the base
reason. A public one fails `Plan`, before any runner downloads 559 MB, unless the ID is on this
list, kept in `.github/actions/plan-scans/osi-licences.txt` and unit-tested:

`0BSD`, `AFL-3.0`, `AGPL-3.0`, `Apache-2.0`, `Artistic-2.0`, `BSD-2-Clause`,
`BSD-2-Clause-Patent`, `BSD-3-Clause`, `BSL-1.0`, `BlueOak-1.0.0`, `CECILL-2.1`,
`CERN-OHL-P-2.0`, `CERN-OHL-S-2.0`, `CERN-OHL-W-2.0`, `ECL-2.0`, `EPL-1.0`, `EPL-2.0`,
`EUPL-1.1`, `EUPL-1.2`, `GPL-2.0`, `GPL-3.0`, `ISC`, `LGPL-2.1`, `LGPL-3.0`, `LPPL-1.3c`, `MIT`,
`MIT-0`, `MPL-2.0`, `MS-PL`, `MS-RL`, `MulanPSL-2.0`, `NCSA`, `OFL-1.1`, `OSL-3.0`,
`PostgreSQL`, `UPL-1.0`, `Unlicense`, `Zlib`.

These are the 38 of the 47 licences GitHub detects (the `_licenses` directory of
`github/choosealicense.com`) that the SPDX licence list marks `isOsiApproved` (list of
2026-11-25), both read on 2026-12-01. The other nine (`BSD-3-Clause-Clear`, `BSD-4-Clause`,
`CC-BY-4.0`, `CC-BY-SA-4.0`, `CC0-1.0`, `GFDL-1.3`, `ODbL-1.0`, `Vim`, `WTFPL`), `NOASSERTION`
(GitHub's "Other") and a missing licence all fail, with the detected ID in the error.
`docs/OPTIONAL_SCANNERS.md` says the caller stays responsible for meeting the terms.

| Alternative | Why it lost |
|---|---|
| Accept any `spdx_id` other than empty, `NOASSERTION` or `NONE` | Passes `CC0-1.0`, `CC-BY-4.0`, `WTFPL` and other licences the terms do not cover. |
| No check, documentation only | A caller could breach the terms by flipping one input. |

### D8. TruffleHog: same commits as gitleaks, verified-only, allow-listed output, fingerprints

**Range.** The commit range logic of the base gitleaks action moves to
`.github/actions/lib/history-range.sh` (or is reused there if task 1.1 finds it already shared),
which prints a base and head as full hashes or a mode. Both secret scanners then read the same
commits. The move changes nothing for gitleaks: the base already scans `pull_request_target`
ranges, fetches a fork's missing head and handles a missing `before`. The only addition is
full-hash output with parents computed by `git rev-parse`, which TruffleHog needs. TruffleHog's
flags:

| `secrets-history` and event | Range | TruffleHog source and flags |
|---|---|---|
| `changes`, `pull_request` or `pull_request_target` | base to head | `git`, `--since-commit <base> --branch <head>` |
| `changes`, `push` with `before` in the clone | before to after | `git`, `--since-commit <before> --branch <after>` |
| `changes`, `push` with an all-zero `before` (new branch) | head commit only | `git`, `--since-commit <after parent> --branch <after>`, or full history for a root commit, with a summary note |
| `changes`, `push` with a `before` missing from the clone | merge base with the default branch to after, or the head commit only without a merge base | `git`, as above, with a notice naming the range |
| `changes`, any other event | working tree | `filesystem "${WORKING_DIRECTORY}"` |
| `full` | whole history | `git`, full history of `HEAD` |
| `none` | working tree | `filesystem "${WORKING_DIRECTORY}"` |

TruffleHog resolves `--since-commit` and `--branch` with go-git: a value that is already a hash is
used as is, and anything else is tried as a revision with the `refs/heads/` and
`refs/remotes/origin/` prefixes (`TryAdditionalBaseRefs`), which does not understand `<sha>^`.
`history-range.sh` therefore computes the parent with `git rev-parse <sha>^` and always passes full
hashes. Like the base gitleaks action, it checks `git cat-file -e <head>^{commit}` before a pull
request range. On `pull_request_target` from a fork, `actions/checkout` fetches only the base
repository's branches, so the head is missing: the script runs
`git fetch --no-tags origin +pull/<number>/head:refs/osw/pull/<number>/head` without checking
anything out, which only adds objects and one private ref for the scanners to read, and falls
back to full history with a notice if the fetch fails. Spike 1.4 found that TruffleHog clones a
`file://` repository into a temporary directory before scanning, and that clone carries refs but
not loose objects named only by `FETCH_HEAD`: a head fetched without a ref fails with "unable to
resolve commit". The private ref under `refs/osw/` fixes that without a checkout and without a
branch, and gitleaks, which reads the objects in place, behaves as before.

Unlike gitleaks, TruffleHog does not also scan the whole working tree under `changes`. Every
candidate it finds is sent to its issuer for verification, so a whole-tree scan would re-verify
the same values on every run. The weekly full-history scan covers the rest.

**Command.** Checkout uses `fetch-depth: 0` and `persist-credentials: false`. A
`working-directory` other than `.` becomes an `--include-paths` file holding
`^<escaped working-directory>/`. The plan's `exclude-paths` output becomes an `--exclude-paths`
file holding `^<escaped prefix>(/|$)` per entry. Both flags exist for the `git` and `filesystem`
sources at v3.100.1 (`main.go`). The command is:

```bash
umask 077
trufflehog "${SOURCE_ARGS[@]}" --results="${RESULTS}" --json --no-update \
  --fail-on-scan-errors --log-level=0 ${CONFIG:+--config "$CONFIG"} \
  > "${RAW}" 2> "${RUNNER_TEMP}/osw/trufflehog/trufflehog.log"
```

The command has no `--fail`, so exit 0 is a finished scan and exit 1 is a scanner error (README,
"Exit Codes"). The gate decides on findings.

**Redaction.** `redact.sh` is an allow-list projection, not a deletion. For each JSON line it
emits only:

- `id`: the fingerprint
- `rule`: `ExtraData.name` when `DetectorName` is `CustomRegex`, otherwise `DetectorName`. At
  v3.100.1 the JSON printer sets `DetectorName` from the detector type (`pkg/output/json.go`), so
  every custom detector reports as `CustomRegex`, and its configured name is only in
  `ExtraData["name"]` (`pkg/custom_detectors/custom_detectors.go`). That one key is copied
  because it comes from the configuration file, not from the secret; the rest of `ExtraData` is
  dropped.
- `title`: `<rule> secret, verified` or `<rule> secret, unknown`, where unknown means
  `VerificationError` is non-empty
- `severity`: `CRITICAL` when `Verified`, otherwise `HIGH`
- `location`: `{path, line}` from `SourceMetadata.Data.Git` or `.Filesystem`, with the commit SHA
  in `notes` when present
- `fixable: true`, because the fix is to revoke the credential

The fingerprint is `TH-` plus the first 16 hex characters of
`sha256(DetectorName + "\n" + (RawV2 if non-empty else Raw))`, computed inside the same step. It
uses `DetectorName` (`CustomRegex` for every custom detector), so renaming a custom detector does
not change existing fingerprints. `Raw`, `RawV2`, `Redacted`, `ExtraData` (apart from the custom
name), `StructuredData` and `SecretParts` never leave the step. All are present in
`pkg/output/json.go` at v3.100.1, and the allow-list also drops any field a later version adds.

**Log guard.** The raw output and the guard's pattern file live under
`$RUNNER_TEMP/osw/trufflehog/` with mode 0600 (`umask 077`), and one `EXIT` trap deletes both.
The patterns come from `jq -r '.Raw, .RawV2 | select(length >= 8)'`, split on newlines, with empty
lines removed, because `RawV2` is empty for most detectors, multi-line values (PEM keys) contain
blank lines, and `grep -F` matches every line on an empty pattern. `grep -F -f <patterns>` then
checks the log. On a match the step withholds the log and fails with "TruffleHog log may contain
a secret; log withheld". No native report is uploaded. The SARIF is derived with `lib/sarif.jq`.

Verification sends each candidate secret to its issuer's API, or to the configured endpoint for a
custom detector. The README says so, and it is the reason `trufflehog` is off by default.

TruffleHog is AGPL-3.0. We download and run the unmodified upstream binary, and neither distribute
nor modify it.

| Alternative | Why it lost |
|---|---|
| `trufflesecurity/trufflehog` GitHub Action | A Docker-based vendor wrapper that bypasses our report and gate. |
| TruffleHog `--sarif` | It needs a second scan, which repeats every verification call. Whether its messages carry raw values is not documented. |
| Delete known secret fields from the JSON | A field added upstream later (as `SecretParts` was) would leak by default. |
| A separate `trufflehog-history` input | Two inputs for the same question would drift. Callers think of "secret scanning history" once. |
| Fingerprint on the custom detector's configured name | Renaming a detector would invalidate every exclusion for it. |

### D9. ZAP: rendered Automation Framework plan against an isolated container

**Image.** The `zap` entry in `versions.json` `images` is `ghcr.io/zaproxy/zaproxy`, version
`2.17.0`, index digest
`sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af`. ZAP 2.17.0 was
released on 2025-12-15. Its stable image tag is rebuilt regularly, and this digest's linux/amd64
image was created on 2026-11-03 from `zaproxy/zaproxy` commit `528bdf4c` (image labels and config,
read 2026-12-01). The stable Dockerfile at that commit downloads the current release, runs
`zap.sh -cmd -silent -addonupdate` at build time, creates user `zap` with UID 1000, installs
python3, and copies `docker/policies/` (including `API-Minimal.policy`) to
`/home/zap/.ZAP/policies/`. Because the scan runs with `-silent`, the add-on versions (including
the OpenAPI add-on) are those of the image build date. OpenAPI 3.1 import arrived in OpenAPI add-on
v49 (2026-01-12), which this build postdates; task 1.5 confirms that the pinned image imports a
FastAPI-generated 3.1.0 document.

ZAP 2.17.1 (released 2026-11-29T16:02Z) was rejected for now: it is two days old on 2026-12-01,
under the 7-day minimum age. Renovate proposes it once it is old enough.

**Job.** The `zap` job runs `resolve-image` (base), then `.github/actions/zap`, then
`report-findings` and `enforce-gates`. The action's scripts:

1. `acquire.sh`:
   - For a `docker-archive:` source, run `docker load -i`. The image to run is `resolve-image`'s
     `image-id`.
   - For a `registry:` source, create a temporary `DOCKER_CONFIG` directory under
     `$RUNNER_TEMP`, then `docker login --password-stdin` with the same credential choice the base
     `syft` action makes. The shared chooser moves to `lib/registry-auth.sh`, which both actions
     call.
   - Then `docker pull` the plan's `image-ref` and delete the `DOCKER_CONFIG` directory. All of
     this happens in one step, with credentials only in that step's `env`, and nothing is written
     to `~/.docker`.
   - This deliberately loads an untrusted image into the daemon, which the base container scan
     avoids. Running the image is the point of a DAST scan. The isolation below and the opt-in
     switch carry that risk, and a new ADR records it.
2. `container.sh start`. Names carry the run, the attempt and the slug, so a crashed job on a
   persistent runner cannot collide with the next one:
   ```bash
   NAME="osw-zap-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}-${SLUG:-default}"
   docker network create --internal "$NAME"
   docker run -d --name "${NAME}-target" --network "$NAME" --network-alias target \
     --cap-drop ALL --security-opt no-new-privileges --pids-limit 512 --memory 2g \
     --env-file "$ENV_FILE" "$IMAGE"
   ```
   The env file is written with mode 0600 from the validated `zap-container-env` lines only.
   `docker run` passes no other variables, so the container sees only its image `ENV` and these.
3. `container.sh wait` starts a waiter on the same network from the pinned ZAP image, which ships
   python3, so no second image is pinned:
   ```bash
   docker run -d --name "${NAME}-wait" --network "$NAME" \
     -v "${GITHUB_ACTION_PATH}/wait.py:/wait.py:ro" "$ZAP_IMAGE" \
     python3 /wait.py "http://target:${TARGET_PORT}${OPENAPI_PATH}"
   ```
   The host loop checks every 2 seconds, up to `zap-ready-timeout-seconds`:
   - `docker inspect -f '{{.State.Running}}' "${NAME}-target"`: when the target has stopped, fail
     at once with its exit code
   - the waiter's state: when it exits 0, the document is served

   On any failure the step prints, in a collapsed group, the target's last 100 log lines, and an
   error naming `zap-target-port` and `zap-openapi-path`, with the hint that the app must listen
   on `0.0.0.0` and must start with all capabilities dropped (an entrypoint that switches user
   with `gosu`, `su-exec` or `chown` cannot).
4. `scan.sh`:
   - Render `plan.template.yaml` to `${WRK}/plan.yaml` by replacing `@PORT@`, `@PATH@` and
     `@MAX_MINUTES@` with the validated values. `WRK` is a `mktemp -d` directory with mode 0777,
     because ZAP runs as UID 1000.
   - Then run:
     ```bash
     docker run --rm --network "$NAME" -v "$WRK:/zap/wrk:rw" \
       "$ZAP_IMAGE" zap.sh -cmd -silent -autorun /zap/wrk/plan.yaml
     ```
   - `-silent` stops update checks and other unsolicited requests. ZAP sends no credentials.
   - Exit 0 and 2 mean the plan finished (2 means plan warnings, which are printed). Exit 1 fails
     as a scan error.
5. `reduce.jq` turns `zap.json` (`traditional-json`) into the native report that is uploaded, by
   allow-list: `@programName`, `@version`, `@generated`, and per site `@name`, `@host`, `@port`,
   `@ssl` and alerts with `pluginid`, `alertRef`, `alert`, `name`, `riskcode`, `confidence`,
   `riskdesc`, `desc`, `solution`, `reference`, `cweid`, `wascid`, `sourceid`, `count`,
   `systemic`, and per instance `uri`, `method`, `param`, `attack` and `evidence`. Everything else
   is dropped, including `otherinfo` (rule 10105 writes decoded Basic credentials there),
   `sequences` (which can replay requests), and any request or response header or body field.
6. `normalise.jq` turns the reduced report into the findings document:
   - `id` is `alertRef`, `aliases` is `[pluginid]`, and `rule` is `pluginid`
   - `title` is `alert`
   - `riskcode` 3, 2 and 1 map to `HIGH`, `MEDIUM` and `LOW`
   - `riskcode` 0, or `confidence` 0 (false positive), maps to `UNKNOWN`
   - `location.endpoint` is the first instance's method and URL path without host or query, for
     example `GET /echo`. There is no `location.path`.
7. `container.sh stop`, as a step with `if: always()`, removes the target and waiter containers
   and the network.

ZAP produces no SARIF. Its findings have no file location, so it joins grant and Scorecard. The
base path filter and link renderer act on `location.path` only, so `location.endpoint` is never
treated as a file. The `reporting` delta modifies the base findings and SARIF requirements to
match (D18).

`plan.template.yaml`:

```yaml
env:
  contexts:
    - name: target
      urls: ["http://target:@PORT@"]
  parameters: {failOnError: true, failOnWarning: false, progressToStdout: true}
jobs:
  - type: openapi
    parameters: {apiUrl: "http://target:@PORT@@PATH@", targetUrl: "http://target:@PORT@", context: target}
  - type: passiveScan-wait
    parameters: {maxDuration: 5}
  - type: activeScan
    parameters: {context: target, policy: API-Minimal, maxScanDurationInMins: @MAX_MINUTES@}
  - type: passiveScan-wait
    parameters: {maxDuration: 2}
  - type: report
    parameters: {template: traditional-json, reportDir: /zap/wrk, reportFile: zap.json}
```

`API-Minimal` enables injection-class rules: SQL injection 40018, remote OS command injection
90020, XXE 90023, SSTI 90035 and others. It leaves out browser-only rules such as reflected XSS
40012, which is why the planted fixture uses command injection. The `traditional-json` template
exists in the reports add-on (`zaproxy/zap-extensions`,
`addOns/reports/src/main/zapHomeFiles/reports/`), checked on 2026-12-01.

**Defaults and the companion template.** `zap-target-port` defaults to `8080` and
`zap-openapi-path` to `/openapi.json`, because `fastapi-app-template` sets `PORT=8080`,
`HOST=0.0.0.0` and `EXPOSE 8080` in its image, and FastAPI serves `/openapi.json` (OpenAPI 3.1.0).
That template also defaults to `AUTH_ENABLED=true` and refuses to start without `OIDC_ISSUER` and
`OIDC_AUDIENCE`, and it validates tokens against a JWKS endpoint that an `--internal` network
cannot reach. The guide's recipe is therefore `zap-container-env: AUTH_ENABLED=false`, which
leaves every endpoint reachable without credentials. The clean ZAP fixture mirrors that start-up
rule, so CI proves the recipe (D15).

| Alternative | Why it lost |
|---|---|
| Packaged `zap-api-scan.py -J` | Its pass, warn and fail exit codes compete with our gate. It is the fallback if task 1.5 finds an AF problem. |
| `zaproxy/action-api-scan` | A vendor wrapper that opens GitHub issues and has its own gate. |
| Publish the target's port and scan `localhost` | It puts the untrusted container on the host network path, and the container could reach the internet. |
| AF `${ENV}` substitution | Not documented for integer fields. Rendering validated values ourselves is deterministic and unit-testable. |
| Reuse the container scan's image | Syft reads registries directly and leaves no image in the daemon, so there is nothing to run. |
| ZAP's `sarif-json` report | It writes every request header and response body per result, its `ruleId` is the plugin ID while our `id` is the alert reference, and its locations are `http://target:…` URLs, so it breaks the SARIF contract and would carry any credential ZAP sent. |
| SARIF derived from the findings document | Code Scanning needs a file location, and an endpoint is not one. |
| One static authentication header from a secret | ZAP's SARIF report writes request headers, rule 10105 decodes Basic credentials into `otherinfo` (and raises a High alert on plain `http://target`), and the companion template cannot validate tokens without its identity provider. Guarding against those leaks would need a header-value search over every artifact and log for a feature the main caller cannot use. Callers turn authentication off in the container instead. |
| A fixed container name `osw-zap-target` | Collides on persistent self-hosted runners after a crashed job. |

### D10. Attestation with `actions/attest`, opt-in, outside pull requests

`actions/attest-sbom` v4 is now a thin wrapper that prints a deprecation warning on every run and
calls `actions/attest` (its README and `action.yml` at v4.1.0, read 2026-12-01). The job calls
`actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2` directly with `subject-name`,
`subject-digest`, `sbom-path`, `push-to-registry: false`, `create-storage-record: false` and
`show-summary: true`. It needs `id-token: write` (Sigstore certificate) and
`attestations: write` (storing the attestation). The `actions/attest` README's first example also
lists `artifact-metadata: write`, which the action needs only to create an artifact storage
record; it creates one only with `push-to-registry: true` (README, "Artifact Metadata Storage
Record", at v4.2.2), and `create-storage-record: false` makes that explicit. `packages: write` is
not needed either, because nothing is pushed.

```yaml
attest-sbom:
  name: "SBOM attestation"
  needs: [plan, container-scan]
  # No permissions block (D2). The plan never runs it on PRs or in the merge queue.
  if: ${{ !cancelled() && needs.plan.result == 'success' && fromJSON(needs.plan.outputs.run).attest-sbom }}
```

The `if:` deliberately does not read `needs.container-scan.result`: the job runs whenever the
container scan published its SBOM, even if that job's gate failed, because an SBOM states what
the image holds, not that it is approved. A static test checks this. Like every scan job, it uses
the shared `runs-on` expression and `timeout-minutes: ${{ inputs.timeout-minutes }}`.

**Subject.** `Plan` requires `image` to carry an `@sha256:` digest when `attest-sbom` is true. The
subject is `image` without tag or digest, and the subject digest is the one in `image`. A
tag-only `image` was rejected: the attestation would silently attach to the platform digest syft
resolved, not to what the caller pushed or deploys. A multi-arch caller passes the index digest
it pushed.

Steps:

1. Reserve the directory and check out self. There is no caller checkout.
2. `preflight.sh`:
   - fails, saying the container scan produced no SBOM, when
     `needs.container-scan.outputs.image-sbom-artifact` is empty. This runs before
     `actions/download-artifact`, which would otherwise download every artifact of the run.
   - fails, naming `id-token: write` and `attestations: write`, when
     `ACTIONS_ID_TOKEN_REQUEST_URL` is unset
   - warns, on a private repository, that attestations there depend on the account's GitHub plan
3. Download that artifact with the pinned `actions/download-artifact`. A missing artifact fails,
   naming it.
4. `check-sbom.sh` mirrors `actions/attest` v4.2.2 `src/sbom.ts`: at most 16 MiB; CycloneDX JSON
   needs `bomFormat`, `serialNumber` and `specVersion`; SPDX JSON needs `spdxVersion` and
   `SPDXID`. The error names the limit or the missing fields.
5. `actions/attest`. `actions/attest` parses the SBOM and stores it as the predicate, so the
   stored predicate is JSON-equal to the artifact, not byte-equal.
6. `summary.sh` writes the summary and outputs.
7. `detail.sh`, with `if: always()`, writes the `detail` output that `Result` shows: the subject
   with its digest and the attestation URL on success, or the stage that failed (preflight, SBOM
   check or signing). With `if: failure() && steps.attest.outcome == 'failure'`, the permission
   hint is repeated.

The summary's verify command is:

```bash
gh attestation verify "oci://<subject>@<digest>" --repo "<caller owner/repo>" \
  --signer-workflow u-ways/oss-security-workflows/.github/workflows/security.yml \
  --predicate-type https://cyclonedx.org/bom
```

The signer is this reusable workflow, not the caller's. Task 1.6 confirms these flags against a
real reusable-workflow attestation from this repository, and task 8.1 from another repository.
Confirmed on 2026-12-01 by `e2e-attestation.yml` on the implementation branch (run
[46595429668](https://github.com/u-ways/oss-security-workflows/actions/runs/46595429668)):
`actions/attest` with `push-to-registry: false` and `create-storage-record: false` created
attestation 74477052 for `registry.k8s.io/pause@sha256:ee6521f2…`, the command above verified
with exactly these flags, and the stored predicate was JSON-equal to the SBOM artifact.

**Scan before push.** The base README recommends scanning a saved image before pushing it, and
`fastapi-app-template` does so. An attestation cannot come from that call: the tar has no
registry digest until it is pushed, and the plan forbids `image-artifact` with `attest-sbom`.
Such callers make a second call after the push with `image: <repository>@<pushed digest>`,
`attest-sbom: true`, every default scan off, and `id-token: write` and `attestations: write`
granted on that call only. That call also keeps the OIDC grant away from the call that runs ZAP
(D2). The e2e attestation workflow uses this second-call shape for a pinned public image digest
from `versions.json`, so this repository pushes no image and creates no GHCR package (D15).

| Alternative | Why it lost |
|---|---|
| `actions/attest-sbom@v4.1.0` | A deprecated wrapper that adds a warning to every run and an extra pin for the same call. |
| Attest automatically whenever `id-token: write` is granted | Callers grant `id-token` for cloud logins too. `attestations: write` cannot be detected before the call. On public repositories each attestation is a permanent entry in the public Sigstore log, so it should be a deliberate choice. |
| `cosign attest` | A second pin. It stores attestations in the registry rather than in GitHub's attestation API, which `gh attestation verify` reads. |
| Generate a fresh SBOM in the attest job | The attested SBOM could differ from the one grant and grype checked. |
| Fall back to the container scan's `image-digest` for a tag-only `image` | Silently attests a platform manifest the caller may never deploy. |

### D11. Shared code added or extended

| File | Change |
|---|---|
| `.github/actions/lib/cvss.jq` | Reused from the base, which scores its Opengrep rules with it: a score string maps to `CRITICAL` (9.0 or more), `HIGH` (7.0), `MEDIUM` (4.0), `LOW` (above 0), or `UNKNOWN` otherwise. OSV-Scanner and CodeQL use it unchanged. |
| `.github/actions/lib/gate.jq` | A `Malicious package: ` title counts under `|fixed` (D5). |
| `.github/actions/lib/history-range.sh` | New home of the base gitleaks range logic (including its `pull_request_target` head fetch), shared with TruffleHog, plus full-hash output with parents from `git rev-parse` (D8). |
| `.github/actions/lib/install-tool.sh` | New `install: codeql-bundle` handler with an `exec` wrapper (D6). OSV-Scanner's bare-binary asset uses the base handler that already installs Opengrep, hadolint, shfmt and yq. |
| `.github/actions/lib/registry-auth.sh` | The credential choice moves out of the `syft` action so ZAP shares it (D9). |
| `.github/actions/lib/render.jq`, `paths.sh` | `location.endpoint` is shown as text and never path-matched (D9). |
| `.github/actions/report-findings` | New input `sarif-category-from-runs` (D6). |
| `.github/actions/plan-scans/plan-scans.sh` | The rules in D3, the licence list in D7, the new attestation reason, and `run` and `reasons` keys for the five jobs. |
| `.github/actions/summarise-result/summarise-result.sh` | Labels for the five jobs, and the `detail` output of `attest-sbom` for its row. |
| `scripts/versions.sh` | Image age from the creation date of the pinned digest's image (D14), and digest detection in `tests/fixtures/**/Dockerfile`. |

### D12. Exclusion IDs

| Scanner | Inputs | Matched against |
|---|---|---|
| OSV-Scanner | `sca-exclusions` and `osv-scanner-exclusions`, merged (D4) | `id` and `aliases` (OSV, GHSA, CVE, PYSEC and other IDs) |
| CodeQL | `codeql-exclusions` | rule ID, for example `py/command-line-injection` |
| TruffleHog | `trufflehog-exclusions` | fingerprint `TH-<16 hex>` |
| ZAP | `zap-exclusions` | `alertRef` (for example `10035-1`) and `pluginid` (for example `90020`) |

### D13. Interface added to `security.yml`

| Input | Type | Default |
|---|---|---|
| `osv-scanner` | boolean | `false` |
| `osv-scanner-fail-on` | string | `HIGH|fixed` |
| `osv-scanner-exclusions` | string | `''` |
| `codeql` | boolean | `false` |
| `codeql-languages` | string | `''` (detect) |
| `codeql-query-suite` | string | `default` |
| `codeql-fail-on` | string | `HIGH` |
| `codeql-exclusions` | string | `''` |
| `trufflehog` | boolean | `false` |
| `trufflehog-results` | string | `verified` |
| `trufflehog-config` | string | `''` |
| `trufflehog-fail-on` | string | `HIGH` |
| `trufflehog-exclusions` | string | `''` |
| `zap` | boolean | `false` |
| `zap-target-port` | number | `8080` |
| `zap-openapi-path` | string | `/openapi.json` |
| `zap-ready-timeout-seconds` | number | `90` |
| `zap-max-minutes` | number | `10` |
| `zap-container-env` | string | `''` |
| `zap-fail-on` | string | `HIGH` |
| `zap-exclusions` | string | `''` |
| `attest-sbom` | boolean | `false` |

There is no new secret. The new outputs are `sbom-attestation-id` and `sbom-attestation-url`,
mapped from `jobs.attest-sbom.outputs`. `result` also `needs` the five new jobs. The
`zap-container-env` description says the values are not secret and must hold no credentials,
because inputs are visible in the calling workflow.

### D14. Pins

The new `versions.json` entries, in the base schema. The SHA-256 values are GitHub's
release-asset `digest` fields, read with `gh api repos/<owner>/<repo>/releases/tags/<tag>` on
2026-12-01, which is what `just verify-versions` compares against. Image digests and creation
dates were read from the registries on the same day.

| Pin | Version | Released | Image created | Age on 2026-12-01 |
|---|---|---|---|---|
| `osv-scanner` | 2.7.1 | 2026-11-09 | | 22 days |
| `codeql-bundle` | 2.27.6 | 2026-11-24 | | 7 days |
| `trufflehog` | 3.100.1 | 2026-11-23 | | 8 days |
| image `zap` | 2.17.0 | 2025-12-15 | 2026-11-03 | 28 days from the build |
| image `e2e-zap-base` | 3.14.10-slim | | 2026-11-24 | 7 days from the build |
| `actions/attest` | 4.2.2 | 2026-08-04 | | 119 days |

```json
{
  "tools": {
    "osv-scanner": {
      "role": "scanner", "repository": "google/osv-scanner", "version": "2.7.1",
      "asset": "osv-scanner_linux_amd64",
      "sha256": "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
      "binary": "osv-scanner", "version-command": ["osv-scanner", "--version"]
    },
    "codeql-bundle": {
      "role": "scanner", "repository": "github/codeql-action", "version": "2.27.6",
      "tag": "codeql-bundle-v{version}", "asset": "codeql-bundle-linux64.tar.zst",
      "sha256": "ebdb5704296af9751b378a03b24fe1f7ede5727455905bb64a9a82939beb1b4b",
      "install": "codeql-bundle", "binary": "codeql",
      "version-command": ["codeql", "version", "--format=terse"]
    },
    "trufflehog": {
      "role": "scanner", "repository": "trufflesecurity/trufflehog", "version": "3.100.1",
      "asset": "trufflehog_{version}_linux_amd64.tar.gz",
      "sha256": "b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69",
      "binary": "trufflehog", "version-command": ["trufflehog", "--version"]
    }
  },
  "images": {
    "zap": {
      "role": "scanner", "image": "ghcr.io/zaproxy/zaproxy", "version": "2.17.0",
      "digest": "sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af"
    },
    "e2e-zap-base": {
      "role": "test", "image": "docker.io/library/python", "version": "3.14.10-slim",
      "digest": "sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604"
    }
  }
}
```

The ZAP fixture Dockerfiles start with `ARG BASE_IMAGE` and `FROM ${BASE_IMAGE}`, and
`e2e-zap-build` passes `--build-arg BASE_IMAGE=<image>:<version>@<digest>` read from
`versions.json`. So the base rule "every container image reference with its digest appears only in
`versions.json`" holds, and `just check-versions` gains a check that no fixture Dockerfile names a
digest. The base pins its e2e `pause` image the same way, under `images` with role `test`.

**Image age.** Version tags such as ZAP's `2.17.0` are rebuilt long after the release, so a
release date says little about the pinned digest. `just verify-versions` measures an image pin's
age from the `created` date in the config of the pinned digest's linux/amd64 image, and requires
both that and the release (where one exists) to be at least 7 days old. The pinned digest must
resolve, but the tag need not still name it: when upstream has rebuilt the tag, `Versions` passes
with a warning naming the new digest (review finding on PR #3). Failing instead would block every
pull request after each upstream rebuild, and for 7 more days after the re-pin.

`actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6 # v4.2.2` is pinned in its `uses:` line
only, like every other action.

The base Renovate `jsonata` manager picks up the new entries. The CodeQL entry needs its `tag`
template turned into an `extractVersion` of `^codeql-bundle-v(?<version>.+)$` (task 4.1). After a
Renovate bump, `just pin-versions` refreshes the digests, as for every other tool.

### D15. Fixtures and tests

```
tests/fixtures/osv-scanner/planted/requirements.txt    jinja2==2.10
tests/fixtures/osv-scanner/planted/package-lock.json   event-stream 3.3.6 -> flatmap-stream 0.1.1 (lockfile entries only)
tests/fixtures/osv-scanner/clean/requirements.txt      six==1.17.0 (no OSV records on 2026-12-01)
tests/fixtures/codeql/planted/app.py                   Flask request.args -> subprocess.run(..., shell=True)
tests/fixtures/codeql/clean/app.py                     same route, allow-listed argument list, no shell
tests/fixtures/trufflehog/planted/settings.env         OSW_FIXTURE_TOKEN=oswfixture_<32 hex, generated once>
tests/fixtures/trufflehog/clean/settings.env           OSW_FIXTURE_TOKEN=${OSW_FIXTURE_TOKEN}
tests/fixtures/trufflehog/detectors.yaml               custom detector "OswFixtureToken", verify http://127.0.0.1:8765/verify (unsafe: true)
tests/fixtures/trufflehog/detectors-reject.yaml        same detector, verify http://127.0.0.1:8765/reject
tests/fixtures/trufflehog/detectors-unreachable.yaml   same detector, verify http://127.0.0.1:9/
tests/fixtures/zap/planted/{Dockerfile,app.py,openapi.json}  stdlib http.server on 0.0.0.0:8080, GET /echo runs a shell
tests/fixtures/zap/clean/{Dockerfile,app.py,openapi.json}    same API, JSON replies, no shell, nosniff and no-store
tests/samples/{osv-scanner,codeql,trufflehog,zap}/     <case>.native.* and golden files (fake secrets only)
tests/e2e/verifier.py                                  answers 200 to POST /verify and 403 to POST /reject on 127.0.0.1:8765
```

- The fixture detector's pattern is `oswfixture_[0-9a-f]{32}`. The planted token exists in exactly
  one file, `tests/fixtures/trufflehog/planted/settings.env`. Stored samples under
  `tests/samples/trufflehog/` use `oswsample_` values, which that pattern cannot match, and a unit
  test searches `tests/samples/` with the pattern to keep it so. The e2e and gate-test
  assertions read the planted value from the fixture file at run time.
- Both ZAP fixtures listen on `0.0.0.0:8080`, serve an OpenAPI `3.1.0` document at
  `/openapi.json`, run as `USER 65534`, and install nothing with pip. Like the companion template,
  both exit with code 3 at start-up unless `AUTH_ENABLED=false` is set, so every e2e call proves
  that `zap-container-env` reaches the container, and one action test proves the early-exit
  failure.
- The CodeQL fixture never installs Flask: build mode `none` resolves library models by import
  path.
- The base self-scan's `exclude-paths` already covers `tests/fixtures` and `tests/samples`, so the
  planted fixtures never fail the self-scan. Dependency review honours `exclude-paths` on manifest
  paths. Dependabot alerts that the OSV fixtures raise on this repository are dismissed as
  test-only, as the base does for its own SCA fixtures (`docs/E2E_TESTS.md`).

CI changes, all in `ci.yml` unless named otherwise. Every call below sets `sca`, `licences`,
`sast`, `secrets`, `iac`, `workflow-lint` and `dependency-review` to `false`,
`container-scan-fail-on: ""`, `post-pr-comment: false`, `scan-in-merge-queue: true` and
`artifact-slug: e2e-<name>`.

- **e2e matrix.** `e2e-optional-planted` and `e2e-optional-clean` over
  `[osv-scanner, codeql, trufflehog]` turn their own scanner on. Planted calls set
  `<scan>-fail-on: ""`. Each matrix entry carries its extra inputs through `include`:
  - `osv-scanner`: `working-directory: tests/fixtures/osv-scanner/<variant>`
  - `codeql`: `working-directory: tests/fixtures/codeql/<variant>` and `codeql-languages: python`
  - `trufflehog`: `working-directory: tests/fixtures/trufflehog/<variant>`,
    `secrets-history: full`, `trufflehog-results: verified,unknown` and
    `trufflehog-config: tests/fixtures/trufflehog/detectors-unreachable.yaml`. The working
    directory becomes TruffleHog's include-paths filter, so neither leg reads anything outside its
    own fixture directory.
- **ZAP e2e.** `e2e-zap-build` runs `just build-e2e-zap-images`, which builds both ZAP fixtures
  with the pinned base image and saves `e2e-zap-planted.tar` and `e2e-zap-clean.tar` as
  unarchived artifacts, as the base `e2e-image-build` job does for its container fixtures.
  `e2e-zap-planted` (`zap-fail-on: ""`) and `e2e-zap-clean` (`zap-fail-on: MEDIUM`, or the task
  1.5 fallback) call the workflow with `zap: true`, `image-artifact` and
  `zap-container-env: AUTH_ENABLED=false`.
- **Attestation skip.** `e2e-attest-pr`, with `if: ${{ github.event_name == 'pull_request' }}`,
  calls the workflow with `attest-sbom: true` and the base's pinned `e2e-registry-image`
  (`registry.k8s.io/pause:3.10@sha256:…`, read from `versions.json` as the base
  `e2e-registry-image` job reads it), and passes its outputs to `e2e-assert`.
- **Assertions.** `e2e-assert` downloads `*.scan.e2e-*` (JSON and SARIF) and `*.sbom.e2e-*`,
  with `merge-multiple: true`. New entries in `tests/e2e/expectations.json` hold each call's
  inputs and expected results: IDs, severities, `gate.default.breached`, the CodeQL planted path
  `tests/fixtures/codeql/planted/app.py`, no `trufflehog` `native.json`, no `zap` SARIF, and for
  TruffleHog at least one finding, all with the same `TH-` fingerprint and all under
  `tests/fixtures/trufflehog/planted/`. The `e2e-attest-pr` expectation (skipped, empty URL) is
  read only on `pull_request`. `e2e-assert` gains `actions: read` and runs
  `just check-e2e-logs`, which wraps `tests/e2e/check-logs.sh`: it lists the jobs of the current
  run attempt with `gh api repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs`, downloads
  the log of each job named "TruffleHog" through `/actions/jobs/{id}/logs`, and fails if
  `grep -F` finds the planted value, which it reads from the fixture file and never prints. After
  review it also reads `Gate tests (trufflehog)`, the only job where a verifier confirms the
  planted value, and `e2e-assert` needs `gate-tests` and `security`, so every log it reads exists.
- **Gate tests.** The base `gate-tests` matrix ("Gate tests") gains the entries `osv-scanner`,
  `codeql`, `trufflehog` and `zap`. Each runs the scanner's real action, `report-findings` and
  `enforce-gates` on its planted fixture with the default gate and `continue-on-error: true` on
  the enforce step, then `just assert-gate-failure <scan>`, which this change teaches the tool
  each new entry expects. As in the base, this is how the default-gate scenarios are proven,
  because a job that calls a reusable workflow cannot use `continue-on-error`.
  - `osv-scanner` and `codeql` run on their planted fixtures.
  - `trufflehog` first runs `just start-e2e-verifier` (which starts `tests/e2e/verifier.py`) and
    scans with `detectors.yaml`, so the planted match is verified and `CRITICAL`. It then renders
    the PR comment body offline with the base comment renderer in dry-run mode (task 1.1 confirms
    the mode or adds one), and greps the step summary, the staged files and that body for the
    planted value.
  - `zap` downloads the planted tar from `e2e-zap-build`, as the base `container-scan` entry does
    from `e2e-image-build`, and scans it with `zap-container-env: AUTH_ENABLED=false`.
- **Action tests.** `action-tests` gains two behaviour checks, each with
  `continue-on-error: true` and a `just assert-outcome` step:
  - TruffleHog with `detectors-reject.yaml` and default `trufflehog-results`, with the verifier
    running: the step succeeds and the report holds no finding.
  - ZAP on the clean fixture tar without the `AUTH_ENABLED=false` line: the wait step fails
    before the timeout with the exit-code message.
- **`Checks`.** The aggregate `needs` every new job. Its rule changes from "every needed job
  succeeded" to "no needed job failed or was cancelled", so event-gated jobs such as
  `e2e-attest-pr` may be skipped. A job skipped because something it needs failed still fails
  `Checks` through that failure.
- **`.github/workflows/e2e-attestation.yml`** (new) runs on `push` to `main` and
  `workflow_dispatch`, with top-level `permissions: {}`, in the second-call shape of D10. It
  pushes nothing: the base design records that this build may not touch GHCR packages, so the
  subject is the base's pinned public `e2e-registry-image` digest, the same one
  `e2e-attest-pr` uses.
  - `attest` calls `security.yml` with `image` set to that reference (read from `versions.json`
    as the base `e2e-registry-image` job reads it), `attest-sbom: true`, the shared e2e inputs
    above (default scans off, empty container gate) and `artifact-slug: e2e-attest`, granting the
    base set plus `id-token: write` and `attestations: write`.
  - `verify` (`contents: read`, `attestations: read`), with `if: ${{ !cancelled() }}`, fails when
    `sbom-attestation-url` is empty, so a skipped attestation cannot pass silently. Otherwise it
    runs `just verify-e2e-attestation`, which runs the D10 verify command for that digest. The
    image is public, so no registry login is needed.
  - Before merge the workflow cannot be dispatched (Context). The implementation branch adds a
    temporary `push: branches: [<implementation branch>]` trigger to prove it, and removes the
    trigger before the PR leaves draft (task 7.4). The first push to `main` after merge proves it
    again (task 8.3).

The self-scan job `Security` adds `trufflehog: true`, and `codeql: true` with
`codeql-languages: actions,python`. `scheduled-security.yml` adds `trufflehog: true`, which then scans
full history through its existing `secrets-history: full`.

### D16. Self-scan choice

The self-scan turns on only the scanners that add value to this repository:

- TruffleHog checks for live secrets across the changed commits, and weekly across history.
- CodeQL `actions` gives a second opinion beside zizmor on the workflows, and `python` covers the
  two Python scripts this change adds (the ZAP readiness waiter and the e2e verifier). Two
  languages also make the self-scan upload a merged two-run SARIF, which proves the
  `sarif-category-from-runs` path on every pull request.
- OSV-Scanner stays off, because this repository's only lockfiles are fixtures.
- ZAP and attestation stay off, because the repository ships no image.

### D17. Documentation

- `docs/OPTIONAL_SCANNERS.md`, upper-case like the base guides. For each scanner it covers what it
  adds over the defaults, how to turn it on, permissions, gate and exclusion IDs, typical runtime
  and licence terms. It also holds the companion template recipe for ZAP (`AUTH_ENABLED=false`,
  why authenticated endpoints are out of scope, binding to `0.0.0.0`, dropped capabilities, the
  time budget), the scan-before-push attestation recipe, and the CodeQL default-setup note.
- README:
  - Reference rows for every new input and output, with descriptions identical to `security.yml`
  - Permissions rows for `packages: read` (ZAP, private GHCR), `id-token: write` and
    `attestations: write` (attestation), with the inheritance note from D2
  - a short "Optional scanners" section linking the guide
- `docs/FAQ.md` entries: why CodeQL is skipped on private repositories and rejects some languages,
  why TruffleHog is off by default, and why ZAP needs an image and sends no credentials.
- `docs/REPORTING.md`: the new skip reason word for word, `location.endpoint`, ZAP among the tools
  without SARIF, the CodeQL category, no native TruffleHog report, and the malicious and
  code-quality labels.
- `docs/E2E_TESTS.md`: one row per new e2e job and for `e2e-attestation.yml`, saying what each
  proves, plus the Dependabot alerts from the OSV fixtures.
- `AGENTS.md`: inventory rows for the five new action directories, `lib/history-range.sh`,
  `lib/registry-auth.sh` and `e2e-attestation.yml`.
- Three ADRs with index rows, at the next free numbers (011 to 013 if the base ends at 010, in
  task order: CodeQL 011, ZAP 012, attestation 013):
  "Run CodeQL from the pinned CLI bundle", "Attest SBOMs only when asked and outside pull
  requests", and "Run the image under test only on an internal network for ZAP". The last records
  why ZAP, as an opt-in exception, departs from base ADR 008 (no untrusted images loaded into the
  daemon) and ADR 009 (never run repository code); accepted ADRs are superseded by new ones, not
  rewritten, so it links both without editing them.
- `docs/diagrams/security-workflow.drawio` gains the five jobs, and `just export-diagrams`
  exports its PNG again and rewrites `security-workflow.drawio.sha256`, which the base `docs.bats`
  compares with the `.drawio` file.

### D18. Spec deltas: added where the base is open, modified where it is closed

The base change wrote its skip reasons as an open contract that later changes extend, and this
change adds its new reason with an ADDED requirement. Five base `reporting` requirements are
closed on a point this change has to extend, so the delta carries them as MODIFIED with their full
text. The list of inputs that accept `|fixed` lives in one of them, the gate grammar, which this
change must modify anyway for malicious packages and `zap-fail-on`, so `osv-scanner-fail-on`
joins the list there:

| Base requirement | Change |
|---|---|
| Every tool produces a normalised findings document | A finding may be located by `location.endpoint` |
| Report artifacts follow one naming scheme | No `native.json` for a native report that can hold secret values |
| Some tools produce no SARIF in v1 | `zap` joins `grant` and `scorecard` |
| SARIF upload to Code Scanning is opt-in | CodeQL appends `/language:<language>` to its category |
| Severity gates use one grammar | `osv-scanner-fail-on` accepts `|fixed`; `|fixed` counts `Malicious package:` findings; `zap-fail-on` rejects `CRITICAL` |

`openspec validate --strict` passes with these MODIFIED blocks before the base is archived; it
notes that archiving needs the base spec, which the archive order already guarantees. Task 1.1
compares each block with the archived base text and carries over any base edit made since.

| Alternative | Why it lost |
|---|---|
| ADDED requirements only | After both changes are archived, the main specs would contradict themselves on these five points. |
| Ask the base to open these five points too | The base is being finalised; a MODIFIED block states the new rule in the one place a reader looks. |

## Spike outcomes (2026-12-01)

Spikes 1.2 to 1.5 ran locally with the pinned binaries and images, installed with
`install-tool.sh` into `.tools/bin`. Their captured outputs are under `tests/samples/<tool>/`,
with local paths replaced by `/home/runner/work/example/example` and fake secrets only.

- **1.1 Base reconciliation.** The base took no D1 fallback: every job checks out
  `job.workflow_repository` at `job.workflow_sha`, sparse to `.github/actions` (cone mode keeps
  the root files, so `versions.json` is there). Every name in Context holds, with three
  additions this change makes: the comment renderer had no dry-run mode, so `report-findings.sh`
  gains a `comment-body` command that renders the body without posting it; the gitleaks range
  logic lived in `gitleaks.sh` (`compute_range`), so it moves to `lib/history-range.sh`; and
  `tests/e2e/assert.sh` required every `e2e-*` job to succeed, so it gains an `event_gated`
  list in `expectations.json` whose jobs may also be skipped. The five MODIFIED `reporting`
  requirements match the archived base text apart from the points this change extends.
- **1.2 OSV-Scanner 2.7.1.** Confirmed: the JSON shape (`results[].source.path`,
  `packages[].package`, `groups[].ids`, `aliases`, `max_severity`), `MAL-2025-20690` for
  `flatmap-stream` `0.1.1` with an empty `max_severity`, exit codes 0 (clean), 1 (findings) and
  128 ("No package sources found"), and that an empty `--config` file stops a planted
  `osv-scanner.toml` from ignoring `GHSA-462w-v97r-4m45` (without it the group disappears). A
  `pom.xml` with `--no-resolve` lists only its declared dependency. `source.path` is absolute, so
  `normalise.jq` makes it relative to the workspace. `jinja2` `2.10`'s group lists
  `PYSEC-2019-217` first, with `GHSA-462w-v97r-4m45` and `CVE-2019-10906` among its IDs and
  aliases, and `max_severity` `8.6`.
- **1.3 CodeQL 2.27.6.** Confirmed locally (the `ubuntu-26.04` run is the PR's e2e and gate
  test): `tar --zstd` extracts the bundle and the wrapper reports `2.27.6`; `database create
  --build-mode=none` works for `python`, `actions` and `javascript-typescript`; `paths` and
  `paths-ignore` restrict extraction for `python` and `actions` (an `actions` database whose
  only workflow is ignored exits 32); a listed language without sources exits 32 ("CodeQL
  detected code written in … but not any written in Ruby"); no marker file appeared from a
  `Makefile`, `setup.py`, `package.json` `preinstall` script or `Rakefile`; the SARIF URIs are
  repository-relative; the suites resolve. With `sarif-latest`, rules sit in `tool.driver.rules`
  and results carry `rule.index` without `toolComponent`, so `normalise.jq` reads the driver
  first and the extensions only when `toolComponent.index` is set. CodeQL appends `/` to
  `automationDetails.id` (`codeql/language:python/`). Create plus analyse took 5 to 15 seconds
  per language for the fixtures. On the `ubuntu-26.04` hosted runner (CI run 46622035722),
  downloading, checking and extracting the full 559 MB bundle took about 5 seconds ("Downloading"
  09:59:38.97Z to "Installed" 09:59:43.69Z in `E2E optional planted (codeql) / CodeQL`, 4.9
  seconds in `Security / CodeQL`), and the analysis 15 seconds for the planted Python fixture and
  26 seconds for `actions` and `python` over this repository. The per-language bundles were not
  measured: at 5 seconds the full bundle leaves nothing worth saving, and ADR 011 rejects them
  because codeql-action still calls them experimental. The merged two-run upload is proven by the
  self-scan, which analyses `actions` and `python` with `upload-sarif: true` (D16).
- **1.4 TruffleHog 3.100.1.** Confirmed: a custom detector whose endpoint answers 200 gives
  `Verified: true` (and copies the response body into `ExtraData.response`, which the allow-list
  drops); 403 gives an unverified result that `--results=verified` and `verified,unknown` drop; a
  closed port gives `VerificationError: "connection refused"`. Custom results have
  `DetectorName: CustomRegex`, the configured name in `ExtraData.name`, an empty `RawV2`, and
  the value in `Raw` and `SecretParts`. `--log-level=0` stderr held no raw value.
  `--include-paths` and `--exclude-paths` work with `git` and `filesystem`; `filesystem .` also
  reads `.git/`, so the exclude file always holds `^\.git(/|$)`. Full hashes work for
  `--since-commit` and `--branch` on a detached merge checkout, and `--branch <sha>` alone scans
  that commit's history. A head fetched with `git fetch origin pull/<n>/head` (only in
  `FETCH_HEAD`) fails, because TruffleHog scans a temporary clone that carries refs only; fetching
  into `refs/osw/pull/<n>/head` works (D8).
- **1.5 ZAP 2.17.0.** Confirmed: the image reports ZAP 2.17.0, runs as UID 1000, ships
  `API-Minimal.policy`, and imports both the fixtures' OpenAPI 3.1.0 document and the companion
  template's committed `docs/api/openapi.json` (7 URLs). The `openapi`, `activeScan` and `report`
  jobs run under `-cmd -silent -autorun` on an `--internal` network and exit 0. Rule `90020`
  fires High (`riskcode` 3, confidence 2) at `GET /echo` on the planted fixture; the clean
  fixture raises no alert at all, so the clean e2e gate stays `MEDIUM`. The waiter from the ZAP
  image saw the document after about 4 seconds; without `AUTH_ENABLED=false` the host loop saw
  the target stop with exit code 3. `--pids-limit 512 --memory 2g` left both fixtures and the
  scan working. `zap.json` holds `@programName`, `@version`, `@generated`, `created`, `insights`,
  `sequences` and `site[]` (`@name`, `@host`, `@port`, `@ssl`, `alerts[]`), as the `reduce.jq`
  allow-list expects.
- **1.6 Attestation.** Not run as a separate throwaway-branch spike: the implementation branch's
  temporary push trigger on `e2e-attestation.yml` (task 7.4) ran the same flow (a reusable
  workflow call with `actions/attest`, `push-to-registry: false`, the pinned public digest and
  `gh attestation verify`), and its outcome is recorded in D10.

## Implementation notes (2026-12-01)

Where the build settled a point this design left open, or departed from it:

- **ADR numbers.** The ADRs follow the task order: 011 "Run CodeQL from the
  pinned CLI bundle", 012 "Run the image under test only on an internal network
  for ZAP" and 013 "Attest SBOMs only when asked and outside pull requests".
- **Merged OSV exclusions.** `report-findings` gains an `exclusions-sources`
  input (a JSON object from exclusion ID to input name), so an expiry notice of
  a merged `sca-exclusions` line names `sca-exclusions`; the
  `osv-scanner-exclusions` text comes first and unchanged, so its line numbers
  stay right. `report-findings.sh` gains a `comment-body` command for the
  offline dry run (1.1).
- **Endpoints.** `lib/paths.sh` needed no change: findings are matched against
  `exclude-paths` in `lib/findings.jq` (`mark_paths`), which reads
  `location.path` only, so an endpoint is never path-matched; `render.jq` shows
  it as text.
- **CodeQL.** The bundle is installed only when there is a language to analyse.
  When none is, the action's `sarif-mode` output is `none` and no SARIF is staged
  or uploaded.
- **TruffleHog.** A finding's commit goes into the document notes
  (`<id> at <path>:<line> was added in commit <sha>.`), because the findings
  schema has no per-finding notes. A `range` scan passes the merge base of the
  pull request's base and head as `--since-commit`, which reads the same commits
  as gitleaks' `base..head`. `tests/e2e/check-logs.sh` reads only the TruffleHog
  jobs (and the TruffleHog gate test) that completed and ran, because a skipped job has no log, and passes
  `--allow-escape-sequences` to `gh api`, which otherwise refuses job logs.
- **ZAP.** `aliases` is `[pluginid]` without the ID, so an alert whose
  reference equals its rule ID has none. The ZAP action test reads the wait
  failure's reason from `$RUNNER_TEMP/osw/zap/wait.error` to prove it failed on
  the exit code, before the 600-second readiness timeout.
- **Versions.** `just verify-versions` accepts image names as well as tool names,
  so one image can be verified alone. The fixture digest check ignores the
  all-zero placeholder digest that the base IaC fixture uses as lint test data.
- **E2E assertions.** `e2e-assert` keeps the base download pattern `*.e2e-*`,
  which already covers `*.scan.e2e-*` and `*.sbom.e2e-*`. `tests/e2e/assert.sh`
  had a precedence bug: every check after the expected IDs ran once per expected
  ID, so a call without `ids` was never checked. The checks now run for every
  call, and the base expectations still hold.
- **Integration check 8.1** runs in another repository, which this build may
  only read; it is left to the maintainer, tracked in
  [issue #4](https://github.com/u-ways/oss-security-workflows/issues/4), and
  moved with the post-merge check 8.3 to the tasks' "Workflow follow-up".
  Its ZAP leg has no target yet either: on 2026-12-01 the registry answered
  `NAME_UNKNOWN` for `ghcr.io/u-ways/fastapi-app-template`, so the template has
  published no image.
- **Pin age.** The CodeQL bundle 2.27.6 was published 2026-11-24T09:57Z, so
  `Versions` (`just verify-versions`) failed on this change's CI runs until it
  reached the 7-day minimum age at 2026-12-01T09:57Z. No pin changed.

## Risks / Trade-offs

- [The base implementation moves a name this design uses, or edits a requirement this change
  modifies] → Task 1.1 reconciles names and MODIFIED blocks before any code. Every later task uses
  the reconciled names.
- [TruffleHog leaks a secret into its log or a new JSON field] → Allow-list projection, the
  `grep -F` log guard, and e2e and action-level assertions that the planted value is absent from
  job logs, artifacts, the summary and the rendered comment.
- [Verification calls send real secrets to their issuers] → Off by default and documented. The
  issuer already holds the secret.
- [ZAP loads and runs an untrusted image on the runner] → Opt-in only. The container runs on an
  internal network with all capabilities dropped, process and memory limits, and no runner
  environment. The registry credentials are deleted first, and hosted runners are ephemeral.
- [ZAP or the target inherits `id-token: write` when the caller attests in the same call] → The
  target container gets no runner environment, and the guide recommends a separate attestation
  call (D2, D10).
- [The ZAP active scan stresses or changes state in the app under test] → It only ever targets the
  caller's own image in a throwaway container, capped by `zap-max-minutes`.
- [The caller's image needs a database or other services to start] → The readiness wait fails
  early when the container exits and prints its log. The guide shows `zap-container-env` for
  selecting an in-memory or stub mode. Multi-container targets are out of scope.
- [An app needs authentication for most endpoints] → ZAP then sees only the open ones. The guide
  tells callers to turn authentication off in the container, as the template recipe does.
- [The 559 MB CodeQL bundle slows the job] → It runs in parallel and only when opted in. On the
  hosted runner the full bundle installs in about 5 seconds (task 1.3 outcome), so the
  per-language bundles, which ADR 011 rejects as experimental, were not measured.
- [Callers with Java, C#, Kotlin or Rust get no CodeQL] → Stated in the plan error, the guide and
  the FAQ. Opengrep covers those repositories by default, and D6 records the safe design for a
  later change.
- [GitHub's licence detection reports an OSI licence but parts of the codebase are not open
  source] → The guide says the caller stays responsible for the CodeQL terms. The check is a
  guard, not a legal opinion.
- [Attestations are permanent public Sigstore log entries] → Opt-in only, never on PRs, and
  documented.
- [Each run of `e2e-attestation.yml` adds a permanent entry to the public Sigstore log for the
  pinned e2e image] → Accepted as test evidence signed by this workflow, one per commit on `main`
  and per push of the implementation branch. Nothing is pushed to a registry, so this repository
  creates no GHCR package and leaves nothing to clean up.
- [A ZAP update makes the clean fixture raise a Medium passive alert] → The clean e2e gate is
  `MEDIUM`, so drift shows. Task 1.5's fallback lowers it to `HIGH` and documents the alert.
- [The 7-day Renovate delay holds back an urgent scanner fix] → Same policy as the base. A
  maintainer can bump `versions.json` by hand and run `just pin-versions`.
- [The companion template's image does not exist yet when this change is built] → The clean ZAP
  fixture mirrors its port and start-up rule, and task 8.1 runs against the real image when it
  exists, or records the gap in the PR.

## Migration Plan

The change is additive. Existing callers change nothing. It ships as a minor release, following
the base `docs/RELEASING.md` minor procedure: the maintainer renames the drafted patch to `v1.1.0`
and publishes it with `just publish-release v1.1.0`, which moves `v1`, and the notes list the new
inputs.
Rollback means reverting the PR and publishing the next patch: no state outlives a run except
attestations, which stay valid and harmless.

## Open Questions

- Should `osv-scanner` later replace grype for repository SCA once both have run side by side on
  real repositories? This does not affect this change. Revisit with evidence after a few releases.
- Should a later change add CodeQL for Java, C#, Kotlin and Rust through a separate,
  permission-less database job (D6)? Revisit when a caller asks.
