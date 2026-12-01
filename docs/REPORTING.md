# Reporting contract

Every scanner in `security.yml` reports the same way: one normalised findings
document, report artifacts with one naming scheme, optional SARIF for Code
Scanning, a step summary, one sticky pull request comment per tool, a severity
gate and time-boxed exclusions. This guide is the reference for all of them.

## Findings document

Each tool run produces `<tool>.scan[.<slug>].json` with
`schema: "oss-security-workflows/findings/v1"`:

```json
{
  "schema": "oss-security-workflows/findings/v1",
  "tool": { "name": "grype", "version": "0.122.1" },
  "scan": "sca",
  "slug": "",
  "target": { "kind": "repository", "ref": "tests/fixtures/sca/planted" },
  "evaluated_on": "2026-12-01",
  "findings": [
    {
      "id": "CVE-2020-1747",
      "aliases": ["GHSA-6757-jp84-gxfx"],
      "rule": null,
      "severity": "CRITICAL",
      "title": "PyYAML arbitrary code execution through full_load",
      "location": { "path": "tests/fixtures/sca/planted/requirements.txt", "line": null },
      "package": { "name": "pyyaml", "version": "5.3", "type": "python", "purl": "pkg:pypi/pyyaml@5.3", "fixed_in": ["5.3.1"] },
      "fixable": true,
      "url": "https://nvd.nist.gov/vuln/detail/CVE-2020-1747",
      "excluded": null
    }
  ],
  "counts": { "critical": 1, "high": 0, "medium": 0, "low": 0, "unknown": 0, "excluded": 0 },
  "gate": {
    "input": "sca-fail-on", "fail_on": "HIGH|fixed", "breached": true, "blocking": 1,
    "default": { "fail_on": "HIGH|fixed", "breached": true, "blocking": 1 }
  },
  "notes": []
}
```

- `severity` is `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` or `UNKNOWN`.
- `location.path` is relative to the repository root. For an image
  (`target.kind: image`) it is the path inside the image, without its leading
  `/`, and it is never linked to the repository. A finding has a location, a
  package, or both.
- `location.endpoint` locates a finding in a running service instead of a file:
  the HTTP method and URL path, without host or query, such as `GET /echo`
  (ZAP). It is shown as text, never linked, and never matched against
  `exclude-paths`.
- Two title prefixes label findings in every view: `Malicious package: ` for an
  OSV-Scanner finding with a `MAL-` advisory (always `CRITICAL`), and
  `Code quality: ` for a CodeQL result whose rule has no security severity
  (always `UNKNOWN`, so it never gates).
- `fixable` is `true` when a fixed version exists.
- `excluded` is `null`, `{"by": "exclusion", "until": "YYYY-MM-DD", "reason": "…"}`
  or `{"by": "path", "path": "<prefix>"}`. Excluded findings stay in every report.
- `counts` counts active findings per severity, plus the excluded ones.
- `gate.default` records whether the default gate would be breached, so a
  report-only caller still sees what the default would block.
- Findings are sorted by severity, then `id`, path and line, and the document
  holds no timestamps, so the same scan gives the same bytes.

## Report artifacts

Each artifact holds one file with the artifact's name, uploaded without
archiving, so it needs `actions/download-artifact` v8 or later:

| Artifact | Content |
|---|---|
| `<tool>.scan[.<slug>].json` | The findings document. |
| `<tool>.scan[.<slug>].sarif` | SARIF 2.1.0, for tools that produce SARIF. |
| `<tool>.scan[.<slug>].native.json` | The tool's own JSON report, for tools that have one that cannot hold secret values. TruffleHog's holds the raw secrets, so it is never uploaded; ZAP's is uploaded only after `reduce.jq` keeps an allow-list of fields. |
| `syft.sbom[.<slug>].cdx.json`, `syft.sbom[.<slug>].syft.json` | The repository SBOM (CycloneDX 1.6 and syft JSON). |
| `syft-image.sbom[.<slug>].cdx.json`, `syft-image.sbom[.<slug>].syft.json` | The scanned image's SBOM. |

`artifact-slug` is lower-cased; every character outside `[a-z0-9._-]` becomes
`-`, runs of `-` collapse, leading and trailing `-` go, and it is cut to 100
characters without a trailing `-` or `.`. `Plan` writes a notice when it changed
the value and fails when nothing is left.

Duplicate names: each name is registered per job, and a second use in one job
fails before uploading. An unarchived upload does not refuse a name that already
exists in the run, so after every upload the job lists the run's artifacts with
that name. Another one created during the current run attempt fails the job,
for example when a workflow calls `security.yml` twice without `artifact-slug`;
one from an earlier attempt (a re-run) only warns.

## SARIF

| Tools | SARIF |
|---|---|
| opengrep, checkov | Native SARIF from the same run, with locations rewritten to repository-relative paths. |
| codeql | Native SARIF, one run per analysed language, with repository-relative locations. |
| grype, grype-image, gitleaks, hadolint, zizmor, actionlint, dependency-review, osv-scanner, trufflehog | Derived from the findings document, so the rule IDs are the finding IDs. |
| grant, scorecard, zap | None in v1: their findings have no file location. |

The SARIF artifact keeps every result and marks excluded ones with a
`suppressions` entry. With `upload-sarif: true` the SARIF is uploaded to Code
Scanning under the category `<tool>` or `<tool>-<slug>`, without excluded or
inline-suppressed results, because Code Scanning opens alerts for suppressed
results anyway. CodeQL uploads one file with one run per language and no
category, so each run's own category, `codeql[-<slug>]/language:<language>`,
replaces earlier results for that language only.

## Step summary and sticky comment

Every tool appends a section to the job's step summary, and on `pull_request`
events with `post-pr-comment: true` keeps one comment per pull request:

```text
<!-- oss-security-workflows:grype[:<slug>] -->
### SCA: grype 0.122.1
Target `<ref>` · commit `<head sha 7>` · gate `HIGH|fixed` (`sca-fail-on`)

> [!CAUTION] (breached) | [!WARNING] (active findings, not breached) | [!NOTE] (excluded only, or none)
> One sentence: what happened and which input to change.

| Critical | High | Medium | Low | Unknown | Excluded |

<details><summary>Findings (n, showing up to 50)</summary>
| Severity | ID | Package or location | Fixed in | Title | Status |
</details>

[Run summary](<run url>) · oss-security-workflows `<workflow sha 7>`
```

The summary is the same body without the marker. Only a bot-authored comment
whose first line is the marker is updated. A comment is created only when there
are active findings; an existing one is updated to say the latest run found
none. Every value taken from a report is escaped (`&`, `<`, `>`, `|`, `[`, `]`
and backticks), so report text forms no HTML, link or image; a zero-width space
follows every `@`, so it mentions no one; line breaks become spaces, fields are
cut to 200 characters, only `https` links are kept, and a body stays below
60,000 characters. Repository findings link to the pull request's head commit;
image findings are not linked.

## Gates

Each scan has a `<scan>-fail-on` input: `CRITICAL`, `HIGH`, `MEDIUM` or `LOW`
(case-insensitive), or empty for report only. A scan fails when an active
finding is at or above the level. `UNKNOWN` findings never fail a gate.
`zap-fail-on` rejects `CRITICAL`, which ZAP never reports; use `HIGH`.

`|fixed` counts only findings with a fixed version, and findings titled
`Malicious package: `, because removing the package is the fix. The inputs that
accept it are those whose findings carry fixed-version data: `sca-fail-on`,
`osv-scanner-fail-on` and `container-scan-fail-on`.

| Gate | Default |
|---|---|
| `sca-fail-on` | `HIGH\|fixed` |
| `licences-fail-on` | `HIGH` |
| `sast-fail-on` | `HIGH` |
| `secrets-fail-on` | `HIGH` |
| `iac-fail-on` | `HIGH` |
| `workflow-lint-fail-on` | `HIGH` |
| `container-scan-fail-on` | `CRITICAL\|fixed` |
| `dependency-review-fail-on` | `HIGH` |
| `scorecard-fail-on` | empty (report only) |
| `osv-scanner-fail-on` | `HIGH\|fixed` |
| `codeql-fail-on` | `HIGH` |
| `trufflehog-fail-on` | `HIGH` |
| `zap-fail-on` | `HIGH` |

Every scan job runs all of its tools and reports before the last step,
enforce-gates, fails the job with one error per breached gate, naming the tool,
the count of blocking findings, the `fail-on` input and the exclusions input.

## Exclusions

Each scan has a `<scan>-exclusions` input of lines `ID,YYYY-MM-DD[,reason]`.
Blank lines and lines starting with `#` are ignored.

- An exclusion is active while today (UTC) is before its date: on the date
  itself the finding gates again, and a notice says to remove the line.
- IDs match `^[A-Za-z0-9@][A-Za-z0-9:._/@+!%-]*$`. A finding matches when its
  `id` or one of its aliases equals the ID.
- A date may be at most 366 days ahead. A malformed line, an invalid calendar
  date or an ID listed twice fails `Plan`, naming the input and the line.

| Scan | IDs |
|---|---|
| SCA, container scan | CVE, GHSA or other vulnerability IDs |
| Licences | Package names or package URLs |
| SAST | Rule IDs |
| Secrets | gitleaks fingerprints (see below) |
| IaC | checkov check IDs or hadolint rule IDs |
| Workflow lint | zizmor audit IDs or actionlint kinds |
| Dependency review | GHSA IDs |
| Scorecard | Check names |
| OSV-Scanner | OSV, GHSA, CVE, PYSEC and other vulnerability IDs; `sca-exclusions` applies too (see below) |
| CodeQL | Rule IDs, such as `py/command-line-injection` |
| TruffleHog | Fingerprints `TH-<16 hex>` |
| ZAP API scan | Alert references such as `10035-1`, or rule IDs such as `90020` |

OSV-Scanner findings are excluded by the active lines of both `sca-exclusions`
and `osv-scanner-exclusions`, so one line covers the same flaw for grype and
OSV-Scanner. An ID in both counts once, the `osv-scanner-exclusions` line wins,
and an expiry notice names the input the line came from.

gitleaks fingerprints have two forms: `<file>:<rule>:<line>` from the working
tree scan and `<commit>:<file>:<rule>:<line>` from the history scan. A finding's
`id` is the fingerprint of the finding kept after merging the two scans, and the
working-tree form is always an alias, so one line in that form excludes the same
file, rule and line in both scans. When a later commit in the change moved the
secret's line, the history finding (at the line it was added) and the
working-tree finding (at its current line) still merge, matched by file, rule
and the secret's entropy, and the current working-tree form becomes an alias
too: exclude the secret with the fingerprint of the line where it is now.

## Path exclusions

`exclude-paths` takes repository-relative path prefixes separated by new lines
or commas; each entry is trimmed and empty entries are dropped. A finding whose
location is an entry or lies under it is excluded by path in every scanner, and
scanners skip those paths where they can, translating each entry to their own
path base. `.oss-security-workflows/`, where the workflow checks out its own
actions, is always excluded. Image findings are never excluded by path: their
locations are paths inside the image, so an entry such as `app` must not hide
`app/lib/…` in an image built with `WORKDIR /app`.

## Uploads never decide the result

Artifact, SARIF and comment failures never fail a scan job. Each failed upload
writes one warning naming the artifact or SARIF category. A duplicate artifact
name is not an upload failure (see above).

## Skip reasons

`Plan` decides which scans run. `Result` shows, word for word, why a scan did
not run:

- `turned off (<input>: false)`
- `skipped in the merge queue: the pull request was already scanned (set scan-in-merge-queue to scan here)`
- `runs only on pull_request events`
- `not requested (no image or image-artifact)`
- `runs only on public repositories`
- `runs only outside pull requests and the merge queue`
- `runs only on push, release, schedule and workflow_dispatch events`

The last two apply to `attest-sbom` only. It skips with the first of them on
every `pull_request*` event (`pull_request`, `pull_request_target`,
`pull_request_review` …) and on `merge_group`, whatever `scan-in-merge-queue`
says: an attestation signs rather than scans. It skips with the second on any
other event outside `push`, `release`, `schedule` and `workflow_dispatch`, such
as `workflow_run` or `issue_comment`, which unreviewed changes can trigger.
