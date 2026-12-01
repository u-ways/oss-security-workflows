# Optional scanners

The default jobs of `security.yml` cover dependencies, code, secrets, images,
infrastructure code and workflows with one engine each. The optional jobs add a
second opinion where one engine is known to miss things, test the running API
rather than its source, or sign what an image holds. They are heavier, slower or
need extra permissions, so each is off until you turn it on with one input.

Every optional scanner reports like a default one: a findings document
`<tool>.scan[.<slug>].json`, SARIF where its findings have a file location, the
step summary, one sticky pull request comment, a `<scan>-fail-on` gate,
`<scan>-exclusions` and `exclude-paths`. `Plan` validates its inputs with the
others, and `Result` shows it as its own row. See [REPORTING.md](REPORTING.md).

| Job | Input | What it adds | Extra permissions | Typical runtime |
|---|---|---|---|---|
| OSV-Scanner | `osv-scanner` | Exact lockfile matching against OSV, including malicious packages | None | Under a minute |
| CodeQL | `codeql` | Semantic data-flow analysis of the code | None | About 3 to 6 minutes per language, plus the bundle download |
| TruffleHog | `trufflehog` | Proof that a leaked credential is live | None | Under a minute for a pull request; longer for full history |
| ZAP API scan | `zap` | A test of the running API | `packages: read` for a private `ghcr.io` image | About 5 to 15 minutes |
| SBOM attestation | `attest-sbom` | A signed record of what the image holds | `id-token: write` and `attestations: write` | Under a minute after the container scan |

None of the optional scanners builds or runs your repository's code or build
tooling, except the ZAP API scan, which runs the image you pass it in an isolated
container.

## OSV-Scanner

**What it adds.** grype matches the packages syft finds; OSV-Scanner matches the
exact versions written in your lockfiles against [OSV](https://osv.dev), which
also serves the OpenSSF malicious-packages data. A finding whose ID or alias
starts with `MAL-` is a known malicious package: it is always `CRITICAL`, its
title starts `Malicious package: `, and it counts under `|fixed` even though no
fixed version exists, because removing the package is the fix.

**How to turn it on.**

```yaml
    with:
      osv-scanner: true
```

**What it runs.** The pinned OSV-Scanner scans `working-directory` recursively
with `--no-resolve` (no transitive resolution of manifests, so no deps.dev calls
and no guessed versions) and `--no-call-analysis=all` (no Go or Rust call
analysis, which loads packages and can run build scripts). It reads an empty
configuration file from outside the workspace, so an `osv-scanner.toml` in your
repository cannot ignore findings with no expiry; the summary names any such
file. A directory without lockfiles passes with a warning.

**Gate and exclusions.** `osv-scanner-fail-on` defaults to `HIGH|fixed`. The
severity is the group's highest CVSS score (9.0 or more `CRITICAL`, 7.0 `HIGH`,
4.0 `MEDIUM`, above 0 `LOW`), else the advisory database severity (`MODERATE`
reads as `MEDIUM`), else `UNKNOWN`, which never gates. Exclusion IDs are OSV,
GHSA, CVE, PYSEC and other vulnerability IDs, matched against the finding's ID
and aliases. The active lines of `sca-exclusions` apply too, so one line covers
the same flaw for grype and OSV-Scanner; an ID in both inputs counts once, and
the `osv-scanner-exclusions` line wins.

**Reports.** `osv-scanner.scan[.<slug>].json`, `.sarif` (derived from the
findings document, with the lockfile as location) and `.native.json`.

**Licence.** OSV-Scanner is Apache-2.0.

## CodeQL

**What it adds.** Opengrep matches patterns; CodeQL follows data from a source,
such as a request argument, to a sink, such as a shell command, across
functions and files. Its results are a second opinion on the same code.

**How to turn it on.**

```yaml
    with:
      codeql: true
      codeql-languages: python # or empty to detect them
```

**Terms.** The GitHub CodeQL Terms and Conditions allow running CodeQL in CI
only on open-source codebases (released under an OSI-approved licence) hosted
and maintained on GitHub.com. So the job skips private and internal
repositories ("runs only on public repositories"), and on a public repository
`Plan` fails unless GitHub detects one of these licences:

`0BSD`, `AFL-3.0`, `AGPL-3.0`, `Apache-2.0`, `Artistic-2.0`, `BSD-2-Clause`,
`BSD-2-Clause-Patent`, `BSD-3-Clause`, `BSL-1.0`, `BlueOak-1.0.0`, `CECILL-2.1`,
`CERN-OHL-P-2.0`, `CERN-OHL-S-2.0`, `CERN-OHL-W-2.0`, `ECL-2.0`, `EPL-1.0`,
`EPL-2.0`, `EUPL-1.1`, `EUPL-1.2`, `GPL-2.0`, `GPL-3.0`, `ISC`, `LGPL-2.1`,
`LGPL-3.0`, `LPPL-1.3c`, `MIT`, `MIT-0`, `MPL-2.0`, `MS-PL`, `MS-RL`,
`MulanPSL-2.0`, `NCSA`, `OFL-1.1`, `OSL-3.0`, `PostgreSQL`, `UPL-1.0`,
`Unlicense`, `Zlib`.

These are the licences GitHub detects that the SPDX licence list marks as OSI
approved. `CC0-1.0`, `NOASSERTION` (GitHub's "Other") and a missing licence fail.
The check is a guard, not a legal opinion: you stay responsible for meeting the
terms.

**Languages.** The pinned bundle runs in build mode `none`, which builds
nothing, and only for the languages whose extraction runs none of your
repository's tooling:

| Language | Accepted | Why |
|---|---|---|
| `actions`, `c-cpp`, `javascript-typescript`, `python`, `ruby` | Yes | Extraction reads the sources only. |
| `csharp`, `java-kotlin`, `rust` | No | Build mode `none` still runs repository build tooling: dotnet restore, Gradle or Maven, `build.rs`. |
| `go`, `swift` | No | They need a build. |

With `codeql-languages` empty the job detects languages from the git-tracked
files in `working-directory` that no `exclude-paths` entry covers, and warns
about each rejected language it sees. `actions` runs only when listed, because
zizmor and actionlint already lint workflows. A listed language without sources
is skipped with a note.

**Query suites.** `codeql-query-suite` is `default` (the bundle's
`<language>-code-scanning.qls`), `security-extended` or `security-and-quality`.

**Gate and exclusions.** `codeql-fail-on` defaults to `HIGH`. A result's
severity is its rule's security severity (9.0 or more `CRITICAL`, 7.0 `HIGH`,
4.0 `MEDIUM`, above 0 `LOW`). A result whose rule has none is a code-quality
finding, `UNKNOWN`, titled `Code quality: `, and never fails a gate. Exclusion
IDs are rule IDs such as `py/command-line-injection`.

**Reports.** `codeql.scan[.<slug>].json` and `codeql.scan[.<slug>].sarif`, one
SARIF file with one run per language. With `upload-sarif: true` each run is
uploaded under its own category, `codeql[-<slug>]/language:<language>`, so a
later upload replaces earlier results for that language only.

**Default setup.** Code Scanning rejects CodeQL SARIF uploaded by other means
while CodeQL default setup is on for the repository, so the upload only warns.
Turn default setup off (Settings, Code security, Code scanning) before using
`codeql` with `upload-sarif: true`.

**Licence.** The CodeQL bundle is under the GitHub CodeQL Terms and Conditions;
see [ADR 011](adr/011-run-codeql-from-the-pinned-cli-bundle.md).

## TruffleHog

**What it adds.** gitleaks finds strings that look like secrets; TruffleHog asks
each credential's issuer whether it is live. A verified finding is a credential
someone can use now.

**How to turn it on.**

```yaml
    with:
      trufflehog: true
```

**Verification sends secrets to their issuers.** For every candidate it finds,
TruffleHog calls the issuer's API (or, for a custom detector, the endpoint in
your configuration) with the candidate. The issuer already holds the secret, but
this is why the scanner is off by default.

**Which commits.** TruffleHog reads the same commits as gitleaks, chosen by the
shared `secrets-history` input: `changes` reads the commits a pull request or
push adds (the head commit alone for a new branch, from the merge base after a
force-push), `full` the whole history of the checked-out ref, and `none` the
working tree. Unlike gitleaks, `changes` does not also scan the whole working
tree: every candidate would be sent to its issuer again on every run. Run a
weekly `secrets-history: full` scan for the rest, as this repository's
`scheduled-security.yml` does. For a fork's pull request on
`pull_request_target`, the job fetches the head into a private ref without
checking it out.

**Results.** `trufflehog-results` is `verified` (the default) or
`verified,unknown`, which adds the candidates whose check ended in an error.
Unverified matches are never reported. Verified findings are `CRITICAL` and
unknown ones `HIGH`; `trufflehog-fail-on` defaults to `HIGH`, so every reported
finding fails the job by default.

**No secret value leaves the job.** TruffleHog's raw output stays in a mode-0600
file outside the workspace and is deleted in the same step. Each finding keeps
only the detector name, the custom detector's configured name, the verification
state, the file, the line, the commit and a fingerprint; every other field,
current or future, is dropped. Before showing TruffleHog's own log, the job
searches it for every raw value and withholds it on a match. No native report is
uploaded, so the reports are `trufflehog.scan[.<slug>].json` and `.sarif` only.

**Fingerprints and exclusions.** A finding's ID is `TH-` and the first 16
hexadecimal characters of the SHA-256 of the detector name, a new line and the
secret, so the same secret keeps one fingerprint in every file and commit, and
renaming a custom detector keeps it too. Exclude with `trufflehog-exclusions`:

```yaml
      trufflehog-exclusions: |
        TH-45869936a37f51b7,2027-01-31,a fixture token that grants nothing
```

**Revoke, do not only delete.** A verified secret is live. Removing it from the
code leaves it in the history and in every clone: revoke or rotate it at its
issuer first.

**Custom detectors.** `trufflehog-config` names a TruffleHog configuration file
in your repository with custom regex detectors and their verification endpoints.
The job fails, naming the input, when the file does not exist.

**Licence.** TruffleHog is AGPL-3.0. The workflow downloads the unmodified
upstream binary and runs it; it neither modifies nor distributes it.

## ZAP API scan

**What it adds.** Every other scanner reads files. The ZAP API scan starts your
image, imports its OpenAPI document and attacks the running API with OWASP
ZAP's API scan rules (SQL injection, OS command injection, XXE, template
injection and others).

**How to turn it on.** Pass the image to run with `image` or `image-artifact`:

```yaml
    with:
      image-artifact: app.tar # a docker save tar from this run, or image: ghcr.io/owner/app@sha256:…
      zap: true
      zap-container-env: AUTH_ENABLED=false
```

**The companion template.** An app built from
[`fastapi-app-template`](https://github.com/u-ways/fastapi-app-template)
listens on `0.0.0.0:8080` and serves its OpenAPI 3.1.0 document at
`/openapi.json`, which are the defaults of `zap-target-port` and
`zap-openapi-path`. It validates tokens against an identity provider and refuses
to start without one unless `AUTH_ENABLED=false`, so that line is the recipe.
ZAP then reaches every endpoint without credentials. An app that validates
tokens against an identity provider cannot be scanned with authentication on:
the container's network has no route to it.

**Isolation.** Running the image is the point of a dynamic scan, so the job
does what the container scan never does and loads the image into Docker. The
container runs on a Docker network created with `--internal` (no route out of
it), publishes no port, drops all capabilities, sets `no-new-privileges`, and
is limited to 512 processes and 2 GiB of memory. It gets no environment from
the runner: only its image's and your `zap-container-env` lines. Registry
credentials (`REGISTRY_USERNAME` and `REGISTRY_PASSWORD`, else the job token for
`ghcr.io`) exist only in a temporary Docker configuration that is deleted
before the container starts. The readiness waiter and ZAP itself, which parse
the app's answers, also drop all capabilities and run with `no-new-privileges`
and process and memory limits (ZAP: 1024 processes, 6 GiB, a 4 GiB heap). The
app's log and ZAP's log are printed with workflow commands stopped, so a line
such as `::error::` from the image is shown as text. The containers and the
network are removed when the job ends, whatever the outcome, also when it is
cancelled mid-scan. See
[ADR 012](adr/012-run-the-image-under-test-only-on-an-internal-network-for-zap.md).

**`zap-container-env` is not secret.** Inputs are visible in the calling
workflow, so put no credentials there. Names starting `GITHUB_`, `RUNNER_` or
`ACTIONS_` are rejected.

**Start-up.** The job waits up to `zap-ready-timeout-seconds` (default 90) for
the OpenAPI document. The app must listen on `0.0.0.0`, not `127.0.0.1`, and
must start with all capabilities dropped: an entrypoint that switches user
with `gosu`, `su-exec` or `chown` cannot. When the container exits during
start-up, the job fails at once with its exit code and its last 100 log lines.

**Time budget.** The active scan stops after `zap-max-minutes` (default 10).
Pulling the images and the default 90-second readiness wait take up to about 3
minutes, and the two passive-scan waits (at most 5 and 2 minutes) and the
reports up to about 7 more. So `Plan` requires `zap-max-minutes` plus 10, plus
any `zap-ready-timeout-seconds` above 90 rounded up to whole minutes, to fit in
`timeout-minutes` (default 20). With `zap-ready-timeout-seconds: 600` and the
default cap, raise `timeout-minutes` to 29.

**The active scan sends attacks.** It only ever targets the throwaway container
of your own image, but an app that writes to external services from
`zap-container-env` would see those writes: point it at stubs.

**Gate and exclusions.** ZAP risk High, Medium and Low map to `HIGH`, `MEDIUM`
and `LOW`; Informational alerts and alerts with False Positive confidence are
`UNKNOWN`. `zap-fail-on` defaults to `HIGH` and does not accept `CRITICAL`,
which ZAP never reports. A finding is located by its endpoint, such as
`GET /echo`, which is shown as text and never matched against `exclude-paths`.
Exclusion IDs are alert references such as `10035-1` or rule IDs such as
`90020`.

**Reports.** `zap.scan[.<slug>].json` and `zap.scan[.<slug>].native.json`, ZAP's
report reduced to an allow-list of fields (no request or response header or
body, no `otherinfo`, no `sequences`). There is no SARIF: an endpoint is not a
file location.

**Permissions.** The job declares no `permissions` block, so it inherits the
calling job's grant: grant `packages: read` to run a private `ghcr.io` image.

**Licence.** ZAP is Apache-2.0.

## SBOM attestation

**What it adds.** The container scan publishes the image's SBOM. With
`attest-sbom: true` the `attest-sbom` job signs that SBOM against the image
digest with `actions/attest`, and stores the attestation in GitHub's
attestation API, where `gh attestation verify` and deploy-time policies read
it. Nothing is pushed to any registry.

**What it needs.** `image` with a digest (`<repository>@sha256:<digest>`, the
digest you pushed; for a multi-arch image, the index digest), not
`image-artifact`. The calling job must grant `id-token: write` (the Sigstore
signing certificate) and `attestations: write` (storing the attestation). It
runs only on `push`, `release`, `schedule` and `workflow_dispatch` events, so
`Result` shows it as skipped for pull requests, in the merge queue, and on
events such as `workflow_run` that unreviewed changes can trigger. It runs
after the container scan whenever that job published
the SBOM, even when the vulnerability gate failed: the attestation says what
the image holds, not that it passed.

**Permissions are inherited.** The job, like `container-scan` and `zap`,
declares no `permissions` block, so it inherits what the calling job grants.
When a call grants `id-token: write`, every such job holds it. Make the
attestation a separate call that turns every other scan off: then only
`container-scan`, which must run to produce the SBOM, and `attest-sbom` hold
the grant, and no job runs the image. `container-scan` still reads the image
with syft and grype while holding the grant, and its OIDC token names the same
signer workflow, so the remaining risk rests on those scanners being pinned by
SHA-256.

**Scan before push, attest after.** A caller that scans a saved image before
pushing it cannot attest in that call: a tar has no registry digest yet. After
the push, make a second call:

```yaml
  attest:
    needs: push
    uses: u-ways/oss-security-workflows/.github/workflows/security.yml@0fa63940edd8ac8ea93cb090f87f22437e5f63db # v1.1.0
    permissions:
      actions: read
      contents: read
      pull-requests: write
      security-events: write
      packages: read # read a private ghcr.io image for the container scan
      id-token: write # the Sigstore signing certificate, on this call only
      attestations: write # store the attestation, on this call only
    with:
      image: ghcr.io/owner/app@${{ needs.push.outputs.digest }}
      attest-sbom: true
      sca: false
      licences: false
      sast: false
      secrets: false
      iac: false
      workflow-lint: false
      dependency-review: false
      container-scan-fail-on: ""
```

**Verify.** The job's summary prints the command, with the digest and the ref
the call ran on filled in:

```bash
gh attestation verify "oci://ghcr.io/owner/app@sha256:<digest>" --repo "owner/app" \
  --signer-workflow u-ways/oss-security-workflows/.github/workflows/security.yml \
  --predicate-type https://cyclonedx.org/bom --source-ref "refs/heads/main"
```

The signer is this reusable workflow, not your caller workflow. In a
deploy-time policy, keep `--source-ref` set to the ref your release was built
from, such as `refs/heads/main` or `refs/tags/v1.2.0`: without it the command
accepts an attestation made from any branch of the repository by a run that
granted the permissions. The outputs
`sbom-attestation-id` and `sbom-attestation-url` hold the attestation, and are
empty when none was made.

**Public log.** On a public repository each attestation is a permanent entry in
the public Sigstore transparency log. On private repositories attestations
depend on your account's GitHub plan; the job warns there, and signing fails
without it.

**Checks before signing.** The job fails before signing when the container scan
produced no SBOM, when the runner cannot request an OIDC token (naming both
permissions), or when the SBOM is larger than 16 MiB or lacks the CycloneDX or
SPDX fields `actions/attest` needs. `Result` shows the stage that failed:
preflight, SBOM check or signing. See
[ADR 013](adr/013-attest-sboms-only-when-asked-and-outside-pull-requests.md).
