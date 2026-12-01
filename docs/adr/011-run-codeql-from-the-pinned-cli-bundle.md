# ADR 011: Run CodeQL from the pinned CLI bundle

| Status | Date | Deciders |
|---|---|---|
| Accepted | 2026-12-01 | u-ways |

## Problem Statement

Callers want CodeQL's semantic data-flow analysis as a second opinion beside
Opengrep. The usual way to run it, GitHub's `codeql-action` `init` and
`analyze`, is a vendor wrapper: it prefers the runner's cached bundle to a pin,
uploads results by default and owns its own reporting, so it bypasses this
workflow's findings document, gate and exclusions (ADR 002, ADR 004). CodeQL
is also not free for every use: its terms allow analysis in CI only on
open-source codebases hosted on GitHub.com. And build mode `none` is not
code-free for every language.

## Decision

- The optional `codeql` job installs the CodeQL bundle 2.27.6 pinned in
  `versions.json` (`codeql-bundle-linux64.tar.zst`, SHA-256 checked before it is
  extracted), behind a two-line wrapper that runs the launcher by its real path.
- It creates one database per language with `--build-mode=none`, from the
  repository root, with `paths` (the working directory) and `paths-ignore`
  (every `exclude-paths` entry) in its configuration, and analyses it with the
  chosen suite. A language without sources (exit code 32) is skipped.
- It accepts only `actions`, `c-cpp`, `javascript-typescript`, `python` and
  `ruby`. `csharp`, `java-kotlin` and `rust` run repository build tooling in
  build mode `none` (Gradle or Maven, dotnet restore, `build.rs`); `go` and
  `swift` need a build. Code running in the job could rewrite the scripts that
  report and gate later in the same job.
- The per-language SARIF files merge into one file with one run per language,
  each with its own category `codeql[-<slug>]/language:<language>`, uploaded
  without a category so each run keeps its own.
- `Plan` skips `codeql` on non-public repositories, and fails it on a public one
  unless the licence GitHub detects is one of the 38 OSI-approved licences it
  can detect (`.github/actions/plan-scans/osi-licences.txt`).

Evidence (spike 1.3, 2026-12-01): no marker file appeared from a `Makefile`,
`setup.py`, `package.json` `preinstall` script or `Rakefile` during
`database create`; `paths` and `paths-ignore` restricted extraction for
`python` and `actions`; SARIF URIs were repository-relative.

## Reasons

| Alternative | Why not chosen |
|---|---|
| `github/codeql-action/init` and `analyze`, pinned by SHA | A vendor wrapper with its own reporting and bundle choice. |
| The per-language bundles (about 111 MB each) | Faster to download, but still called experimental by codeql-action v4.39. |
| Accept `csharp`, `java-kotlin` and `rust` in build mode `none` | Their extraction runs repository build tooling in a job that holds `security-events: write`. |
| Accept any detected licence other than none | Passes `CC0-1.0`, `CC-BY-4.0` and others the terms do not cover. |

## Consequences

- Callers with only Java, C#, Kotlin, Rust, Go or Swift get no CodeQL; Opengrep
  still covers them. A later change may add a permission-less database job for
  those languages.
- The 559 MB bundle adds download time, so the job runs in parallel and only
  when asked; nothing is installed when no language is found.
- A repository with CodeQL default setup turned on rejects CodeQL SARIF uploaded
  by other means; callers turn default setup off to use `upload-sarif`.
- The licence check is a guard, not a legal opinion: callers stay responsible
  for the CodeQL terms.

## Related documents

- `.github/actions/codeql/`, `docs/OPTIONAL_SCANNERS.md`.
- GitHub CodeQL Terms and Conditions:
  https://github.com/github/codeql-cli-binaries/blob/main/LICENSE.md
- CodeQL build options for compiled languages:
  https://docs.github.com/en/code-security/code-scanning/creating-an-advanced-setup-for-code-scanning/codeql-code-scanning-for-compiled-languages
