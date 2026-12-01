# End-to-end tests and evidence

This guide lists what the end-to-end calls, gate tests and action tests in
`.github/workflows/ci.yml` prove, which behaviours are verified offline only,
and the one-off evidence recorded while building the workflow.

## Spike evidence (2026-12-01)

The spikes ran on the throwaway branch `spike/add-security-workflow`, since
deleted, on `ubuntu-26.04` (image `20261122.9.1`, Docker 29.4.2).

### S1: actions resolve at the workflow's own commit

Recorded in [ADR 001](adr/001-compose-actions-from-the-workflows-own-commit.md).

### S2: scanner flags and outputs

Every pinned tool ran on the draft fixtures with the commands in each action's
header; the native outputs are in `tests/samples/<tool>/`. Findings that shaped
the actions:

- Opengrep 2.0.0 scans nothing under `tests/` unless the repository root has a
  `.semgrepignore`; with one, the planted fixture's findings appear. Without
  `--no-rewrite-rule-ids` a rule ID becomes
  `github.actions.opengrep.rules.python.python-subprocess-shell-true`; with it,
  the bare ID. `metadata.security-severity` is copied into the SARIF rule's
  `properties`. A `nosemgrep` line is absent from the JSON report and present in
  the SARIF with an `inSource` suppression. `--exclude=/<path>` anchors at the
  project root.
- syft 1.57.2 records locations relative to its scan root with a leading `/`
  and lists the lockfiles' own projects (the npm root package and the uv
  virtual project) as packages, so an SBOM of a project without dependencies
  is not empty.
- gitleaks 8.30.1 fingerprints are `<file>:<rule>:<line>` in `dir` mode and
  `<commit>:<file>:<rule>:<line>` in `git` mode; `--redact` replaces the value
  in `Secret` and `Match`.
- checkov 3.4.5's binary, run from the working directory with `-d .`, reports
  JSON paths as `/main.tf` and SARIF URIs as `main.tf`. Traced with `strace`,
  it made no outbound connection with `--skip-download` and contacted the
  vendor platform without it. The image fallback
  (`bridgecrew/checkov:3.4.6` by digest, `--network none`) produced the same
  frameworks' results.
- zizmor 1.33.1 on a sub-directory root collected that directory's
  `.github/workflows/`; on the git root it collected only this repository's
  workflows and actions.

### S3: GitHub behaviours

| Question | Answer |
|---|---|
| `upload-artifact` v7.0.2, `archive: false`, `overwrite: false`, same name from two jobs | Both uploads succeeded; the run held two artifacts with one name. |
| The same on a re-run (attempt 2) | Succeeded again; the earlier attempt's artifacts have `created_at` before the attempt's `run_started_at`. |
| `download-artifact` v8.0.2, `pattern` with `merge-multiple` | Downloads unarchived artifacts as plain files; of two artifacts with one name, one file is kept. |
| SARIF with `suppressions` | Uploaded; the suppressed result became an open alert. |
| SARIF with an image path (`usr/lib/…`) | Uploaded; the alert shows that path. |
| Dependency graph compare API | `403 Forbidden` while the dependency graph was off; with it on, it listed `pyyaml` 5.3 as added with two critical advisories. Branch names with `/` in `base...head` return 404, so the action uses commit SHAs. |
| Push protection against the planted `generic-api-key` value | The push was accepted (push protection covers provider patterns only). |
| syft reading a public `ghcr.io` image with a job token lacking `packages: read` | Succeeded, with the token and anonymously. |
| Image store on `ubuntu-26.04` | containerd (`io.containerd.snapshotter.v1`). |
| `.Id` of a default `docker build` | The digest of the OCI image index that `index.json` names (the build attaches an attestation manifest). |
| `.Id` of a `--provenance=false --sbom=false` build | The digest of the single image manifest that `index.json` names. |
| `.Id` after `docker load` of each tar on a second runner | Equal to the build-time `.Id` in both cases. |

A classic-store tar (Docker 29.10.1 with the containerd snapshotter off) also
has an `index.json` naming a manifest, but its `.Id` is the config digest; it
carries the legacy `repositories` file, which containerd-store tars do not.
The stored metadata for every layout is in `tests/samples/resolve-image/`.

### S4: moving a tag with the job token

Recorded in [ADR 010](adr/010-move-the-floating-major-tag-with-the-owners-credentials.md).
