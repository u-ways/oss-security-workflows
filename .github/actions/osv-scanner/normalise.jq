# OSV-Scanner JSON (scan source --format json) to a findings document: one
# finding per vulnerability group of each package. Needs: include "cvss"; (run
# jq with -L on the lib directory).
# $root: the workspace, stripped from the absolute lockfile paths.
# $ref: the scanned working directory. $version: the OSV-Scanner version.

include "cvss";

def database_level:
  {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "LOW": "LOW"}[ascii_upcase] // "UNKNOWN";

def severity_rank: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}[.] // 4;

def repo_path: ltrimstr($root + "/") | ltrimstr("./");

# The highest advisory database severity among the group's vulnerabilities.
def database_severity($vulns):
  [$vulns[] | .database_specific.severity // empty | database_level] | sort_by(severity_rank) | first // "UNKNOWN";

def fixed_versions($vulns; $package):
  [$vulns[] | .affected[]?
    | select(.package.name == $package.name and (.package.ecosystem // $package.ecosystem) == $package.ecosystem)
    | .ranges[]?.events[]? | .fixed // empty] | unique;

{
  schema: "oss-security-workflows/findings/v1",
  tool: {name: "osv-scanner", version: $version},
  scan: "osv-scanner",
  slug: "",
  target: {kind: "repository", ref: $ref},
  findings: [
    .results[]? | (.source.path | repo_path) as $path
    | .packages[]? | .package as $package | (.vulnerabilities // []) as $all
    | .groups[]? | (.ids // []) as $ids
    | [$all[] | select(.id as $id | $ids | index($id) != null)] as $vulns
    | (($ids[1:] + (.aliases // [])) | unique - [$ids[0]]) as $aliases
    | ([$ids[0]] + $aliases | any(startswith("MAL-"))) as $malicious
    | (if $malicious then "CRITICAL"
       elif ((.max_severity // "") | cvss_level) != "UNKNOWN" then (.max_severity | cvss_level)
       else database_severity($vulns) end) as $severity
    | fixed_versions($vulns; $package) as $fixed
    | {
        id: $ids[0],
        aliases: $aliases,
        rule: null,
        severity: $severity,
        title: (if $malicious then "Malicious package: \($package.name)"
                else ([$vulns[] | .summary // empty | select(length > 0)] | first) // "\($ids[0]) in \($package.name) \($package.version)" end),
        location: {path: $path, line: null},
        package: {name: $package.name, version: $package.version, type: $package.ecosystem, purl: ($package.purl // null), fixed_in: $fixed},
        fixable: ($fixed | length > 0),
        url: "https://osv.dev/vulnerability/\($ids[0])",
        excluded: null
      }
  ],
  notes: []
}
