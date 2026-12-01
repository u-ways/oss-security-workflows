# Optional scanners

The default jobs of `security.yml` cover dependencies, code, secrets, images,
infrastructure code and workflows with one engine each. The optional jobs add a
second opinion where one engine is known to miss things, test the running API
rather than its source, or sign what an image holds. They are heavier, slower or
need extra permissions, so each is off until you turn it on with one input.

Every optional scanner reports like a default one: a findings document
`<tool>.scan[.<slug>].json`, SARIF where its findings have a file location, the
step summary, one sticky pull request comment, a `<scan>-fail-on` gate,
`<scan>-exclusions` and `exclude-paths`. `Plan` validates its inputs with the
others, and `Result` shows it as its own row. See [REPORTING.md](REPORTING.md).

| Job | Input | What it adds | Extra permissions | Typical runtime |
|---|---|---|---|---|
| OSV-Scanner | `osv-scanner` | Exact lockfile matching against OSV, including malicious packages | None | Under a minute |

None of the optional scanners builds or runs your repository's code or build
tooling.

## OSV-Scanner

**What it adds.** grype matches the packages syft finds; OSV-Scanner matches the
exact versions written in your lockfiles against [OSV](https://osv.dev), which
also serves the OpenSSF malicious-packages data. A finding whose ID or alias
starts with `MAL-` is a known malicious package: it is always `CRITICAL`, its
title starts `Malicious package: `, and it counts under `|fixed` even though no
fixed version exists, because removing the package is the fix.

**How to turn it on.**

```yaml
    with:
      osv-scanner: true
```

**What it runs.** The pinned OSV-Scanner scans `working-directory` recursively
with `--no-resolve` (no transitive resolution of manifests, so no deps.dev calls
and no guessed versions) and `--no-call-analysis=all` (no Go or Rust call
analysis, which loads packages and can run build scripts). It reads an empty
configuration file from outside the workspace, so an `osv-scanner.toml` in your
repository cannot ignore findings with no expiry; the summary names any such
file. A directory without lockfiles passes with a warning.

**Gate and exclusions.** `osv-scanner-fail-on` defaults to `HIGH|fixed`. The
severity is the group's highest CVSS score (9.0 or more `CRITICAL`, 7.0 `HIGH`,
4.0 `MEDIUM`, above 0 `LOW`), else the advisory database severity (`MODERATE`
reads as `MEDIUM`), else `UNKNOWN`, which never gates. Exclusion IDs are OSV,
GHSA, CVE, PYSEC and other vulnerability IDs, matched against the finding's ID
and aliases. The active lines of `sca-exclusions` apply too, so one line covers
the same flaw for grype and OSV-Scanner; an ID in both inputs counts once, and
the `osv-scanner-exclusions` line wins.

**Reports.** `osv-scanner.scan[.<slug>].json`, `.sarif` (derived from the
findings document, with the lockfile as location) and `.native.json`.

**Licence.** OSV-Scanner is Apache-2.0.
