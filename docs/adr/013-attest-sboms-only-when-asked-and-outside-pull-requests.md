# ADR 013: Attest SBOMs only when asked and outside pull requests

| Status | Date | Deciders |
|---|---|---|
| Accepted | 2026-12-01 | u-ways |

## Problem Statement

Callers want a signed record of what an image holds, which deploy-time
policies can check. GitHub's `actions/attest` signs an SBOM with a Sigstore
certificate and stores the attestation in GitHub. Signing needs
`id-token: write` and `attestations: write`, which most callers never grant,
and GitHub fails a whole run at start-up when any job asks for a permission
the caller did not grant. On a public repository every attestation is a
permanent entry in the public Sigstore log. And the SBOM must describe the
image the caller pushed, not a platform manifest the workflow happened to
resolve.

## Decision

- An optional `attest-sbom` job, off by default, runs after `container-scan`
  whenever that job published its image SBOM, even when its vulnerability
  gate failed: an SBOM states what the image holds, not that it is approved.
- It declares no `permissions` block, so it inherits the caller's grant and
  never fails a caller that does not attest.
- `Plan` requires `image` with a `sha256:` digest and forbids `image-artifact`;
  the subject is `image` without tag or digest, and the subject digest the one
  in `image`. A multi-arch caller passes the index digest it pushed.
- `Plan` skips the job on `pull_request`, `pull_request_target` and
  `merge_group` events, with "runs only outside pull requests and the merge
  queue", whatever `scan-in-merge-queue` says: an attestation signs rather
  than scans.
- The job checks the SBOM artifact, the OIDC grant and the SBOM itself before
  signing, calls `actions/attest` v4.2.2 by SHA with `push-to-registry: false`
  and `create-storage-record: false`, and writes a ready-to-run
  `gh attestation verify` command with this workflow as signer.
- Callers that scan a saved image before pushing it attest in a second call
  after the push, with every default scan off and the two permissions granted
  on that call only. This repository's `e2e-attestation.yml` proves that shape
  for a pinned public image digest, pushing nothing.

## Reasons

| Alternative | Why not chosen |
|---|---|
| `actions/attest-sbom` v4 | Now a deprecated wrapper over `actions/attest` that warns on every run. |
| An explicit permissions block on the job | Every caller that never attests would fail at start-up. |
| Attest whenever `id-token: write` is granted | Callers grant it for cloud logins too, and each attestation is a public, permanent log entry. |
| Attest inside `container-scan` | Puts signing in the job that parses the untrusted image, and hides a signing failure among scan results. |
| Fall back to the scanned platform digest for a tag-only `image` | Silently attests a manifest the caller may never deploy. |
| `cosign attest` | A second pin, storing attestations in the registry rather than where `gh attestation verify` reads them. |

## Consequences

- Every job without a `permissions` block inherits `id-token: write` when the
  caller grants it, including `container-scan` and `zap`; the guide recommends
  the separate attestation call so no job that handles the image holds it.
- Attestations on private repositories depend on the account's GitHub plan;
  the job warns there.
- Each run of `e2e-attestation.yml` adds one public Sigstore log entry for the
  pinned e2e image, as test evidence signed by this workflow.

## Related documents

- `.github/actions/attest-sbom/`, `.github/workflows/e2e-attestation.yml`,
  `docs/OPTIONAL_SCANNERS.md`.
- `actions/attest`: https://github.com/actions/attest
- Deprecation notice: https://github.com/actions/attest-sbom
