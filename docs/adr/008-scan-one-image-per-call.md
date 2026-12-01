# ADR 008: Scan one image per call, from a registry or a same-run tar

| Status | Date | Deciders |
|---|---|---|
| Accepted | 2026-12-01 | u-ways |

## Problem Statement

Callers want to scan the image they are about to push, not only images already
in a registry, and they need proof that what they push is what was scanned.
Docker 29 makes the containerd image store the default for fresh installs, and
under it an image's ID is no longer its config digest. Logging in to a registry
with `docker login` writes credentials to disk beside untrusted content.

## Decision

- One image per call: `image` (a tag, a sha256 digest or both; never an
  implied `latest`) or `image-artifact` (an artifact from this run holding one
  tar written by `docker save`, with exactly one image). Several images mean
  several calls with distinct `artifact-slug`s.
- syft reads the image directly, from the registry or the tar, never through
  Docker. Registry credentials live only in syft's step environment:
  `REGISTRY_USERNAME` and `REGISTRY_PASSWORD` when both are set, else the job
  token for `ghcr.io`, else none. grype then scans that SBOM as `grype-image`.
- The workflow outputs `image-id`, `image-config-digest`, `image-digest` (for a
  registry image) and `image-counts`. `image-id` is what
  `docker image inspect --format '{{.Id}}'` reports after `docker load` of the
  tar under the store that wrote it: the digest of the descriptor `index.json`
  names (containerd store), or the config digest (classic store).
- The container scan job has no permissions block, so it inherits
  `packages: read` only when the caller grants it.

Evidence (spike S3, `ubuntu-26.04`, Docker 29.4.2, containerd store): a default
build's `.Id` was its OCI index digest, a `--provenance=false --sbom=false`
build's was its single manifest digest, both equal after `docker load` on a
second runner; a classic-store tar (Docker 29.10.1) also has an `index.json`
but its `.Id` is the config digest, and only the classic store writes the
legacy `repositories` file. Stored metadata for every layout is in
`tests/samples/resolve-image/`.

## Reasons

| Alternative | Why not chosen |
|---|---|
| Several images per call | One `image-id` and one gate per call keep the outputs and the result unambiguous. |
| `docker login` and `docker pull` | Writes credentials to disk and loads untrusted images into the daemon. |
| Always report the config digest as the image ID | Under the containerd store it does not match `docker image inspect` after `docker load`, so the comparison before pushing would fail. |
| A vendor scanning action | Hides the binary and adds its own reporting. |

## Consequences

- A caller compares `image-id` with `docker image inspect --format '{{.Id}}'`
  after `docker load` of the same tar on the same kind of runner.
- `image-counts` counts every active finding whatever its fix state, with a
  `fixable` breakdown; a platform that denies any Critical should set
  `container-scan-fail-on: CRITICAL`, because the default `CRITICAL|fixed`
  passes an unfixable Critical.

## Related documents

- `.github/actions/resolve-image/`, `.github/actions/syft/`.
- Docker Engine 29 release notes: https://docs.docker.com/engine/release-notes/29/
