## ADDED Requirements

### Requirement: The image SBOM is attested against the image digest
When `attest-sbom` is `true` and the plan lets it run, the `attest-sbom` job SHALL make a signed SBOM attestation with `actions/attest`, pinned to a full commit SHA, without pushing anything to a registry. The subject SHALL be the registry and repository of `image` without tag or digest, and the subject digest the `sha256:` digest in `image`. The predicate SHALL be JSON-equal to the image SBOM artifact named by `image-sbom-artifact`.

#### Scenario: Attestation for a pushed image
- **WHEN** `attest-sbom: true`, `image: ghcr.io/u-ways/example@sha256:<digest>` and the event is `push`
- **THEN** an attestation exists for subject `ghcr.io/u-ways/example` with digest `sha256:<digest>`, and its predicate is JSON-equal to `syft-image.sbom.cdx.json`

#### Scenario: Attestation is verifiable
- **WHEN** the e2e test runs the `gh attestation verify` command that the job printed
- **THEN** verification succeeds

### Requirement: The attestation attests what was scanned, not whether it passed
The `attest-sbom` job SHALL run after `container-scan` whenever the container scan published the image SBOM, even when the container scan's vulnerability gate failed. When `container-scan` published no SBOM, it SHALL fail before downloading any artifact, saying the container scan produced no SBOM.

#### Scenario: Run condition ignores the scan's gate
- **WHEN** the unit tests parse `security.yml`
- **THEN** the `attest-sbom` job's `if:` does not refer to `needs.container-scan.result`

#### Scenario: No SBOM
- **WHEN** the unit tests run the preflight script with an empty `image-sbom-artifact` value
- **THEN** it fails with an error saying the container scan produced no SBOM, before any download

### Requirement: Attestation needs the OIDC grant
Before signing, the job SHALL check that the runner can request an OIDC token. When it cannot, the job SHALL fail with an error telling the caller to grant `id-token: write` and `attestations: write` on the calling job. When the signing call is refused, the job SHALL repeat that hint after the action's own error.

#### Scenario: Missing id-token permission
- **WHEN** `attest-sbom: true`, the event is `push` and the calling job does not grant `id-token: write`
- **THEN** the job fails before signing, with an error naming both permissions

### Requirement: Oversized or unsupported SBOMs are refused
Before signing, the job SHALL refuse an SBOM larger than 16 MiB, and one that `actions/attest` would not accept: CycloneDX JSON needs `bomFormat`, `serialNumber` and `specVersion`; SPDX JSON needs `spdxVersion` and `SPDXID`. The error SHALL state the size limit or the missing fields.

#### Scenario: SBOM too large
- **WHEN** the image SBOM is 17 MB
- **THEN** the job fails before signing, with an error that states the 16 MiB limit

#### Scenario: CycloneDX without a serial number
- **WHEN** the image SBOM has `bomFormat: CycloneDX` and `specVersion` but no `serialNumber`
- **THEN** the job fails before signing, with an error naming `serialNumber`

### Requirement: The attestation is visible to the caller
After signing, the job SHALL write to the step summary the attestation URL and a ready-to-run `gh attestation verify` command. The command SHALL have the subject digest, the caller repository, this workflow as signer, the SBOM predicate type and the caller's ref as `--source-ref` filled in, so it accepts only attestations made from that ref. The job SHALL set the outputs that feed `sbom-attestation-id` and `sbom-attestation-url`.

#### Scenario: Summary shows how to verify
- **WHEN** an attestation is made
- **THEN** the step summary holds the attestation URL and a `gh attestation verify oci://...` command with the subject digest and `--source-ref` filled in

### Requirement: Callers that scan before pushing attest in a second call
The README and `docs/OPTIONAL_SCANNERS.md` SHALL give the recipe for callers that scan a saved image before pushing it: after the push, a second call with `image: <repository>@<pushed digest>`, `attest-sbom: true`, every default scan off, and `id-token: write` and `attestations: write` granted on that call only. The recipe SHALL also grant `packages: read`, which the container scan needs to read a private `ghcr.io` image.

#### Scenario: Second call shape
- **WHEN** the e2e attestation workflow calls `security.yml` in that second-call shape for the pinned e2e registry image digest, with `attest-sbom: true`, every default scan off, and `id-token: write` and `attestations: write` granted on that call only
- **THEN** the call passes, `sbom-attestation-url` is not empty, and `gh attestation verify` succeeds for that digest
