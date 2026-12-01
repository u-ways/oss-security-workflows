# ADR 009: Scan lockfiles only and never run repository code

| Status | Date | Deciders |
|---|---|---|
| Accepted | 2026-12-01 | u-ways |

## Problem Statement

Dependency scanners resolve more packages when they can build the project:
install a toolchain, run `uv sync` or `npm install`, or call a caller-provided
set-up action. That means running the scanned repository's code. Scan jobs hold
`pull-requests: write` and `security-events: write`, and on a pull request the
code may come from anyone who can open one.

## Decision

Version 1 never runs repository code. syft reads lockfiles and manifests
directly (`uv.lock`, `poetry.lock`, `Pipfile.lock`, `requirements*.txt`,
`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock` and others), and
a coverage check fails the scan when a manifest that declares dependencies has
no lockfile, or when declared dependencies resolve to no packages. There is no
set-up hook: callers need no `setup-env` or similar action.

Scanner configuration files in the scanned repository are not loaded either:
syft, grype and hadolint get a configuration file from outside the workspace,
and `.checkov.yaml` and `.checkov.yml` are deleted from the throwaway checkout
before checkov runs, because checkov loads them from the scanned directory even
with `--config-file`, and they can name external checks, which are Python.
Callers tune results with the time-boxed `*-exclusions` inputs and inline skips.

## Reasons

| Alternative | Why not chosen |
|---|---|
| A caller-provided `.github/actions/setup-env` run before the scan | Runs untrusted code in a job whose token can write pull request comments and Code Scanning alerts. |
| Build in a separate job without the write permissions | The SBOM would come from a job we cannot trust, and tool installs add minutes. |
| Let syft resolve through package managers | The same code execution through build scripts and plugins. |

## Consequences

- Ecosystems without lockfiles (Maven, Gradle without `gradle.lockfile`,
  Cargo without `Cargo.lock`, .NET without `packages.lock.json`) get a warning
  that transitive dependencies are not scanned.
- Callers keep their lockfiles committed, which they should anyway.
- The FAQ answers "Does my repository need a set-up hook?" with no, and lists
  which repository configuration files the scanners use.

## Related documents

- `.github/actions/syft/detect-lockfiles.sh`.
- `docs/FAQ.md`.
