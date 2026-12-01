# sbom-licences Specification

## Purpose

Publishes software bills of materials for the repository and for scanned images, and checks the
repository's dependency licences against a policy before they ship.

## Requirements

### Requirement: The repository SBOM is published
When `sca` or `licences` is `true`, the `sca` job SHALL publish the repository SBOM that grype and grant evaluated as two artifacts: `syft.sbom[.<slug>].cdx.json` (CycloneDX 1.6 JSON) and `syft.sbom[.<slug>].syft.json` (syft JSON). The workflow SHALL output `sbom-artifact` with the CycloneDX artifact's name.

#### Scenario: SBOM artifacts and output
- **WHEN** a caller runs the default scans with `artifact-slug` unset
- **THEN** the run has artifacts `syft.sbom.cdx.json` and `syft.sbom.syft.json`, and the `sbom-artifact` output is `syft.sbom.cdx.json`

#### Scenario: The scanned SBOM is the published SBOM
- **WHEN** the e2e assertions compare the package list in `syft.sbom.e2e-sca-planted.syft.json` with the packages grype matched
- **THEN** every matched package appears in the published SBOM

### Requirement: Callers are told how to download SBOMs
The README rows for `sbom-artifact` and `image-sbom-artifact`, and the FAQ, SHALL state that these artifacts are single unarchived files that need `actions/download-artifact` v8 or later, with a SHA-pinned example.

#### Scenario: Download note
- **WHEN** the documentation tests read the README Outputs table
- **THEN** they fail unless the `sbom-artifact` and `image-sbom-artifact` rows mention `actions/download-artifact` v8

### Requirement: The image SBOM is published
The `container-scan` job SHALL publish the SBOM of the scanned image as `syft-image.sbom[.<slug>].cdx.json` and `syft-image.sbom[.<slug>].syft.json`, and the workflow SHALL output `image-sbom-artifact` with the CycloneDX artifact's name.

#### Scenario: Image SBOM output
- **WHEN** a caller scans an image with `artifact-slug: api`
- **THEN** the `image-sbom-artifact` output is `syft-image.sbom.api.cdx.json` and that artifact exists in the run

### Requirement: SBOM generation looks up licences only when needed
When `licences` is `true`, syft SHALL look up licences from the Python, JavaScript and Go package registries for packages whose lockfile entries carry no licence. When `licences` is `false`, syft SHALL make no licence lookups.

#### Scenario: Python lockfile without licence data
- **WHEN** the e2e call scans `tests/fixtures/licences/clean`, whose `uv.lock` carries no licence data, with `licences: true`
- **THEN** the published SBOM records each package's licence as published on PyPI

#### Scenario: No lookups without the licence check
- **WHEN** the unit tests run the syft action script with a stubbed `syft` and `licences: false`
- **THEN** none of the `SYFT_*_SEARCH_REMOTE_LICENSES` variables is set for the stub

### Requirement: Licences are checked against a policy
When `licences` is `true` (the default), the `sca` job SHALL check the repository SBOM with grant against the policy at `licences-policy`, or against the built-in default policy when that input is empty. The tool name SHALL be `grant`.

#### Scenario: Caller policy
- **WHEN** `licences-policy: .github/grant.yaml` and that file allows only `MIT`
- **THEN** a dependency licensed `Apache-2.0` is reported as a denied licence

#### Scenario: Missing policy file
- **WHEN** `licences-policy` names a file that does not exist
- **THEN** the job fails before scanning with an error naming `licences-policy` and the path

### Requirement: The default licence policy allows permissive and weak copyleft licences
The built-in policy SHALL allow 0BSD, Apache-2.0, BlueOak-1.0.0, BSD-2-Clause, BSD-3-Clause, BSL-1.0, CC0-1.0, CC-BY-4.0, EPL-2.0, ISC, LGPL-2.1 and LGPL-3.0 (only and or-later), MIT, MIT-0, MPL-2.0, OFL-1.1, PSF-2.0, Python-2.0, Unicode-3.0, Unicode-DFS-2016, Unlicense, X11 and Zlib, and deny every other licence.

#### Scenario: Strong copyleft dependency
- **WHEN** the e2e call scans `tests/fixtures/licences/planted`, which declares a dependency licensed `GPL-3.0-only`
- **THEN** `grant.scan.json` lists it as a denied `HIGH` finding with `gate.default.breached: true`

#### Scenario: Default gate on the planted fixture
- **WHEN** the gate tests run the licence actions on `tests/fixtures/licences/planted` with default inputs
- **THEN** the enforce step's outcome is `failure` and its errors name grant and `licences-fail-on`

#### Scenario: Permissive dependencies only
- **WHEN** `tests/fixtures/licences/clean` is scanned
- **THEN** the licence gate passes

### Requirement: Licence findings use the shared severity scale
A denied licence SHALL be a `HIGH` finding with the package as its location and the licence as its title. A package with no detected licence SHALL be a `LOW` finding. Findings SHALL be gated by `licences-fail-on` (default `HIGH`) and excluded by `licences-exclusions`, whose IDs are package names or package URLs.

#### Scenario: Package without a detected licence
- **WHEN** a package in the SBOM has no licence
- **THEN** grant's normalised report lists it as `LOW` and the default gate passes

#### Scenario: Excluded package
- **WHEN** `licences-exclusions` holds `pkg:npm/left-pad,2027-03-01,legal approved` and today is before that date
- **THEN** a denied licence on that package is reported as excluded and does not fail the gate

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
