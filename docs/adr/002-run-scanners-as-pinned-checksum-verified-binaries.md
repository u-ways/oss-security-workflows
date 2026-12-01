# ADR 002: Run scanners as pinned, checksum-verified binaries

| Status | Date | Deciders |
|---|---|---|
| Accepted | 2026-12-01 | u-ways |

## Problem Statement

A security workflow runs third-party scanners with access to the caller's
code, a token that can write pull request comments and Code Scanning alerts,
and sometimes registry credentials. In March 2026 attackers published a
malicious Trivy release (0.69.4) and rewrote tags of its GitHub Actions with
stolen credentials, recorded as
[CVE-2026-33634](https://nvd.nist.gov/vuln/detail/CVE-2026-33634). Every
workflow that pulled the latest release or a floating action tag ran it. We
must control exactly which scanner binary runs and how soon a new release is
adopted.

## Decision

- Every scanner and development tool is a release asset pinned by version and
  SHA-256 digest in `versions.json`, the only file that names a version.
  `.github/actions/lib/install-tool.sh` downloads it over HTTPS, refuses it
  unless `sha256sum` matches, checks the version it reports, and runs only on
  Linux x86-64. Nothing is restored from the Actions cache.
- A pin is adopted only when its release is at least 7 days old.
  `just verify-versions` enforces this on every pull request, and Renovate uses
  `minimumReleaseAge: "7 days"`.
- Our own composite actions run the CLIs. No vendor wrapper actions; the few
  third-party actions left (checkout, upload and download artifact,
  upload-sarif) are pinned by full commit SHA.
- No Trivy in any form.
- checkov runs as its 3.4.5 Linux binary (`checkov_linux_X86_64.zip`), the
  latest release that ships one; 3.4.6, 3.4.10, 3.4.11 and 3.4.12 ship none.

Fallback pins, kept here only:

| Tool | Fallback | Pin |
|---|---|---|
| Opengrep | 1.33.1 `opengrep_manylinux_x86` | `46e8133cc490f9f50518061590ce2f6be5a08afaeda034471c0ceda4b3899808` |
| checkov | image `docker.io/bridgecrew/checkov:3.4.6` | index `sha256:b4b7e9d419ddb9ae7a257678ee39cb5d9e5569f604723297dd9cec7fd4571bff` |

If no checkov release with a Linux binary appears by 2027-01-11, or
`just pin-versions` cannot pin a proposed version, the image replaces the
binary in an update to this ADR, run with `--network none` and a read-only
mount. `pip install --require-hashes` is the second fallback.

## Reasons

| Alternative | Why not chosen |
|---|---|
| Vendor wrapper actions (anchore scan and SBOM, gitleaks, Scorecard, dependency review) | They hide which binary runs, add a second update channel, and the gitleaks action needs a licence key for organisations. |
| Install from `apt` or `pip` | Versions differ per runner image; no digest pinning. |
| Cache binaries between runs | A poisoned cache could replace a security binary. |
| Latest releases | Adopts a compromised release within minutes, as callers of Trivy did. |
| The checkov image instead of its binary | Stronger isolation, but against the pinned-binary decision, Docker Hub rate limits and a 188 MB pull per job. |

## Consequences

- A digest proves we run the release we reviewed, not that it is benign; the
  7-day cooldown gives the community time to catch a bad release.
- Renovate cannot compute asset digests, so its pull requests fail the
  `Versions` job until someone runs `just pin-versions`.
- Only Linux x86-64 runners are supported in v1.

## Related documents

- `versions.json`, `scripts/versions.sh`, `.github/actions/lib/install-tool.sh`.
- checkov 3.4.5 release: https://github.com/bridgecrewio/checkov/releases/tag/3.4.5
