# container-scan Specification

## Purpose

Scans one container image per call for known vulnerabilities, whether it sits in a registry or
was just built and saved in the same run, so a caller can scan before it pushes.

## Requirements

### Requirement: One image is scanned per call
When `image` or `image-artifact` is set, the `container-scan` job SHALL build an SBOM of the image with syft and scan it with grype using a freshly downloaded vulnerability database. The tool name SHALL be `grype-image`. A caller that needs several images SHALL call the workflow once per image with a distinct `artifact-slug`.

#### Scenario: Planted image from a same-run tar
- **WHEN** CI builds `tests/fixtures/container-scan/planted` (an image from `scratch` carrying `PyYAML-5.3.dist-info`), saves it with `docker save`, uploads the tar and calls the workflow with `image-artifact`
- **THEN** `grype-image.scan.json` lists a Critical finding for `pyyaml` 5.3

#### Scenario: Clean image
- **WHEN** CI scans the image built from `tests/fixtures/container-scan/clean` (from `scratch`, one static file)
- **THEN** `grype-image.scan.json` has no findings and the job passes with default gates

### Requirement: Image references are validated and never assume latest
`image` SHALL hold one reference with a tag, a `sha256:` digest of 64 hex characters, or both. A reference without tag or digest, with whitespace, or with an invalid repository path SHALL fail `Plan`. Upper-case repository names SHALL be lower-cased with a notice.

#### Scenario: No tag or digest
- **WHEN** a caller sets `image: ghcr.io/acme/api`
- **THEN** `Plan` fails, saying the workflow never assumes `latest` and asking for a tag or digest

#### Scenario: Upper-case owner
- **WHEN** a caller sets `image: ghcr.io/Acme/api:1.2.3`
- **THEN** the scan uses `ghcr.io/acme/api:1.2.3` and a notice reports the change

#### Scenario: Invalid reference at the action level
- **WHEN** the action tests run `resolve-image` directly with `image: ghcr.io/acme/api` and `continue-on-error: true`
- **THEN** the step outcome is `failure`

### Requirement: Registry images are read with the narrowest credentials
For a registry image, syft SHALL read the image directly from the registry, with credentials only in that step's environment. It SHALL use `REGISTRY_USERNAME` and `REGISTRY_PASSWORD` when both are set, otherwise the job token for `ghcr.io`, otherwise anonymous access. When only one of the two secrets is set, the job SHALL warn and ignore it.

#### Scenario: Public image by digest
- **WHEN** a caller sets `image: registry.k8s.io/pause:3.10@sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a`
- **THEN** the image is scanned anonymously and `image-digest` holds the digest of the platform image that was scanned

#### Scenario: Access denied
- **WHEN** the unit tests run the syft image step with a stubbed `syft` that fails with a 401 or 403 registry answer
- **THEN** the step fails with an error that suggests granting `packages: read` for GHCR or passing `REGISTRY_USERNAME` and `REGISTRY_PASSWORD`

#### Scenario: Credential choice
- **WHEN** the unit tests run the syft image step with a stubbed `syft` that records its environment, for a `ghcr.io` image with no secrets, with both secrets, with only `REGISTRY_USERNAME`, and for a `docker.io` image with no secrets
- **THEN** the stub sees the job token for `ghcr.io`, the secrets when both are set, the job token plus a warning when only one is set, and no credentials for `docker.io`

### Requirement: Same-run tar artifacts hold exactly one image
`image-artifact` SHALL name an artifact from the current run that holds exactly one `.tar` file written by `docker save` with exactly one image. Attestation manifests (platform `unknown/unknown`, or the annotation `vnd.docker.reference.type: attestation-manifest`) SHALL NOT count as images. When `image` is also set it SHALL name a tag inside that tar and SHALL NOT carry a digest.

#### Scenario: Two images in one tar
- **WHEN** the tar's manifest lists two images
- **THEN** the job fails with an error saying one image per call is supported

#### Scenario: Build with provenance
- **WHEN** the unit tests resolve stored tar metadata of one image built with BuildKit provenance, whose index lists the platform manifest and an attestation manifest
- **THEN** the check counts one image and passes

#### Scenario: Digest with an artifact
- **WHEN** a caller sets both `image-artifact` and an `image` with a digest
- **THEN** `Plan` fails, naming both inputs

### Requirement: The scanned image is identified in outputs
For a tar, the workflow SHALL output `image-id`, the ID `docker image inspect --format '{{.Id}}'` reports after `docker load` of that tar under the image store that wrote it. It SHALL be empty for a registry image. `image-config-digest` SHALL hold the scanned platform image's config digest.

#### Scenario: Scan before push
- **WHEN** CI builds the planted image, saves and scans its tar, then runs `docker load` of the same tar in a later job on `ubuntu-26.04`
- **THEN** `docker image inspect --format '{{.Id}}'` of the loaded image equals the `image-id` output

### Requirement: The image ID follows the store that wrote the tar
A tar with an `index.json` and no legacy `repositories` file was written by the containerd store, and its `image-id` SHALL be the digest of the descriptor `index.json` names for the image: an image index when the build attached attestations, otherwise a single image manifest. A tar with a `repositories` file was written by the classic store, and its `image-id` SHALL be the config digest from `manifest.json`.

#### Scenario: Image ID under the containerd store
- **WHEN** the unit tests resolve stored tar metadata whose `index.json` names the image by an OCI image index
- **THEN** `image-id` is that index's digest and `image-config-digest` is the platform image's config digest

#### Scenario: Image ID of a containerd build without attestations
- **WHEN** the unit tests resolve stored tar metadata whose `index.json` names the image by a single image manifest and that has no `repositories` file
- **THEN** `image-id` is that manifest's digest and `image-config-digest` is the image's config digest

#### Scenario: Image ID under the classic store
- **WHEN** the unit tests resolve stored tar metadata from the classic store, in both the `<hex>.json` layout and the `blobs/sha256/<hex>` layout with its `index.json`
- **THEN** `image-id` and `image-config-digest` both equal the config digest

### Requirement: Registry digest and finding counts are output
The workflow SHALL output `image-digest`, the registry manifest digest of the scanned platform image (empty for a tar), and `image-counts`, a JSON object with the active findings per severity whatever their fix state plus a `fixable` object with the same keys counting only findings that have a fixed version. The README SHALL say which value to compare before pushing and that `image-counts` ignores fix state unless read through `fixable`.

#### Scenario: Counts for admission policies
- **WHEN** the planted image is scanned
- **THEN** `image-counts` is a JSON object with keys `critical`, `high`, `medium`, `low`, `unknown` and `fixable`, `critical` is at least 1, and `fixable` has the same five severity keys

### Requirement: Container gate and exclusions
Severities SHALL map as for the repository SCA scan. Findings SHALL be gated by `container-scan-fail-on` (default `CRITICAL|fixed`) and excluded by `container-scan-exclusions`, whose IDs are vulnerability IDs.

#### Scenario: Default gate on the planted image
- **WHEN** the gate tests run the container scan actions on the planted image tar with default inputs
- **THEN** the enforce step's outcome is `failure` and its errors name grype-image and `container-scan-fail-on`
