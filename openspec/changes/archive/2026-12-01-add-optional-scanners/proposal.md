# Proposal: add optional scanners

## Why

The default `security.yml` (change `add-security-workflow`) covers dependencies, code, secrets,
images, IaC and workflows with one engine per concern. Some callers want a second opinion where one
engine is known to miss things:

- exact lockfile matching against OSV, including malicious-package advisories
- semantic data-flow analysis
- proof that a leaked credential is live
- a test of the running API rather than its source

They also want a signed record of what an image contains. These checks are heavier, slower or need
extra permissions, so they belong behind inputs that default to off.

## What Changes

- New opt-in job `osv-scanner` (input `osv-scanner`). OSV-Scanner v2 scans the lockfiles under
  `working-directory` without resolving or building anything, and gates on OSV advisories.
  Malicious-package advisories (`MAL-` IDs) always rank Critical. One exclusion line in
  `sca-exclusions` covers the same flaw for grype and OSV-Scanner.
- New opt-in job `codeql` (input `codeql`). The pinned CodeQL CLI bundle analyses the languages
  whose extraction runs no repository tooling: `actions`, `c-cpp`, `javascript-typescript`,
  `python` and `ruby`. The job runs only on public repositories with a detected OSI-approved
  licence, because the CodeQL terms allow CI use only on open-source codebases hosted on
  GitHub.com.
- New opt-in job `trufflehog` (input `trufflehog`). TruffleHog v3 scans the commits that
  `secrets-history` selects for gitleaks, and by default reports only secrets it verified as live.
  Its output is cut down to an allow-list, so secret values never reach logs, artifacts, comments
  or Code Scanning.
- New opt-in job `zap` (input `zap`, shown as "ZAP API scan"). It starts the scanned image as a
  container on an internal Docker network, waits for its OpenAPI document (default `/openapi.json`
  on port 8080, as the companion `fastapi-app-template` serves it), and runs a pinned OWASP ZAP API
  scan against it. ZAP sends no credentials.
- New opt-in job `attest-sbom` (input `attest-sbom`). It signs the container scan's image SBOM
  against the digest in `image` with `actions/attest`, when the caller grants `id-token: write`
  and `attestations: write`. It never runs on pull request or merge queue events.
- `Plan` validates the new inputs and decides, with a reason, whether each new job runs. `Result`
  reports each new job and includes it in the `results` output.
- Every new scanner follows the existing reporting contract:
  - normalised findings document
  - `<tool>.scan[.<slug>].<ext>` artifacts
  - opt-in Code Scanning upload (ZAP has no SARIF, like grant and Scorecard)
  - step summary
  - sticky PR comment
  - `<scan>-fail-on` gate
  - `<scan>-exclusions` time-boxed exclusions
  - `exclude-paths`
- Pins go into `versions.json` under the existing pin checks and Renovate rules.
- Planted and clean fixtures per scanner, e2e self-calls with assertions, new entries in the
  base "Gate tests" matrix, action-level failure tests, an attestation e2e workflow that pushes no
  image, a self-scan with TruffleHog and CodeQL, `docs/OPTIONAL_SCANNERS.md`, README reference and
  permission rows, an updated job-graph diagram, and three ADRs.
- No breaking changes. Every new input defaults to off, so existing callers see no difference.

## Capabilities

### New Capabilities

None. Each optional scanner extends the capability that already owns its concern.

### Modified Capabilities

All of these come from `add-security-workflow`, which is archived first. Most deltas add
requirements. The `reporting` delta also modifies five base requirements whose text is closed on
a point this change extends: the findings location (ZAP endpoints), the artifact names (no native
TruffleHog report), the tools without SARIF (ZAP), the SARIF category (CodeQL per language) and
the gate grammar (`|fixed` on `osv-scanner-fail-on`, malicious packages, and no `CRITICAL` for
ZAP).

- `security-workflow`: the five switches, plan validation and run decisions, the ZAP time budget,
  job permissions and inherited OIDC power, `Result` rows and attestation outputs.
- `sca`: OSV-Scanner lockfile scan, repository ignore files, malicious-package ranking, severity,
  gate and exclusions.
- `sast`: CodeQL licence precondition, pinned bundle, the languages it accepts, language
  detection, repository-relative paths, path exclusions, query suites, severity and per-language
  SARIF categories.
- `secrets`: TruffleHog commit range, verified-only default, allow-listed output, log guard,
  fingerprints, gate and custom detectors.
- `container-scan`: ZAP API scan of the running image, credential handling, container isolation,
  readiness wait, the companion template recipe, report reduction and risk mapping.
- `sbom-licences`: signed attestation of the image SBOM against the image digest, its
  preconditions and outputs, and the recipe for callers that scan before pushing.
- `reporting`: tool names and artifacts of the optional scanners, endpoint locations, the five
  modified requirements above, and labels for malicious and code-quality findings.
- `testing-and-release`: fixtures, e2e, gate and action-level tests, the secret-absence checks,
  the attestation proof without pushing an image, unit tests, pins and image age, the self-scan and documentation.

## Impact

- `.github/workflows/security.yml` gains:
  - 22 inputs
  - no secret
  - two outputs (`sbom-attestation-id`, `sbom-attestation-url`)
  - five jobs, more `Plan` rules and a longer `Result` `needs` list
- New composite actions: `.github/actions/osv-scanner/`, `.github/actions/codeql/`,
  `.github/actions/trufflehog/`, `.github/actions/zap/` and `.github/actions/attest-sbom/`.
- New pinned dependencies:
  - OSV-Scanner v2.7.1 (Apache-2.0)
  - CodeQL bundle 2.27.6 (GitHub CodeQL Terms)
  - TruffleHog v3.100.1 (AGPL-3.0, run unmodified)
  - ZAP image 2.17.0 (Apache-2.0)
  - `actions/attest` v4.2.2 (MIT)
  - `python:3.14.10-slim` as the ZAP fixtures' base image (test only)
- Callers that opt in to `attest-sbom` must pass `image` with a digest and grant
  `id-token: write` and `attestations: write`. Callers that opt in to `zap` must pass `image` or
  `image-artifact`, plus `packages: read` for private GHCR images.
- CI time when switched on: CodeQL adds about 3 to 6 minutes per language and ZAP about 5 to 15
  minutes. Both run in parallel with the default jobs.

## Out of scope

- CodeQL for languages whose extraction runs repository tooling or needs a build (C#, Java and
  Kotlin, Rust, Go, Swift), custom CodeQL packs, and private repositories.
- Authenticated ZAP scans of any kind, including a static header. ZAP's SARIF report writes
  every request header, its rule 10105 decodes Basic credentials into its report, and the
  companion template validates tokens against an identity provider that an internal network
  cannot reach. Callers turn authentication off in the container instead.
- Spidering or browser-driven DAST of web UIs, and scanning anything other than the image under
  test.
- Pushing attestations to the registry, SLSA build provenance, and checking attestations at deploy
  time (the platform's admission policies own that).
- TruffleHog sources other than git and the working tree, and its `analyze` command.
- OSV-Scanner guided remediation, image scanning (grype owns image CVEs) and licence scanning
  (grant owns licences).

## Sources

- OSV-Scanner documentation: https://google.github.io/osv-scanner/
- OpenSSF malicious packages: https://github.com/ossf/malicious-packages
- GitHub CodeQL Terms and Conditions:
  https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md
- CodeQL build options for compiled languages:
  https://docs.github.com/en/code-security/code-scanning/creating-an-advanced-setup-for-code-scanning/codeql-code-scanning-for-compiled-languages
- SPDX licence list (OSI approval flags): https://github.com/spdx/license-list-data
- TruffleHog README and custom detectors: https://github.com/trufflesecurity/trufflehog
- ZAP Automation Framework: https://www.zaproxy.org/docs/automate/automation-framework/
- `actions/attest`: https://github.com/actions/attest, and the deprecation notice in
  https://github.com/actions/attest-sbom
