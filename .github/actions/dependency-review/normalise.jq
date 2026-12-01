# The dependency graph compare API's answer to a findings document: one finding
# per advisory on each package the pull request adds. Removed packages are not
# findings. $ref names the compared commits.
def severity: {"critical": "CRITICAL", "high": "HIGH", "moderate": "MEDIUM", "low": "LOW"}[. // "" | ascii_downcase] // "UNKNOWN";
def https: if (. // "" | tostring | startswith("https://")) then . else null end;

{
  schema: "oss-security-workflows/findings/v1",
  tool: {name: "dependency-review", version: "compare-api"},
  scan: "dependency-review",
  slug: "",
  target: {kind: "pull-request", ref: $ref},
  findings: [
    .[]? | select(.change_type == "added") | . as $pkg
    | .vulnerabilities[]? | {
        id: .advisory_ghsa_id,
        aliases: [],
        rule: null,
        severity: (.severity | severity),
        title: (.advisory_summary // .advisory_ghsa_id),
        location: {path: $pkg.manifest, line: null},
        package: {name: $pkg.name, version: $pkg.version, type: $pkg.ecosystem, purl: ($pkg.package_url // null), fixed_in: []},
        fixable: false,
        url: (.advisory_url | https),
        excluded: null
      }
  ],
  notes: []
}
