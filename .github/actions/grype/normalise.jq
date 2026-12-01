# grype JSON (run with --by-cve on a syft SBOM) to a findings document.
# $wd: the working directory for repository scans, "" for an image.
# $tool: grype or grype-image. $scan: sca or container-scan. $kind/$ref: the target.
def severity:
  {"Critical": "CRITICAL", "High": "HIGH", "Medium": "MEDIUM", "Low": "LOW", "Negligible": "LOW"}[.] // "UNKNOWN";

def repo_path:
  if . == null then null
  else ltrimstr("/") as $p | if $wd == "" or $wd == "." then $p else ($wd | rtrimstr("/")) + "/" + $p end
  end;

def https: if (. // "" | tostring | startswith("https://")) then . else null end;

def title:
  (.vulnerability.description // "") as $d
  | if ($d | length) > 0 then ($d | split("\n")[0])
    else "\(.vulnerability.id) in \(.artifact.name) \(.artifact.version)" end;

{
  schema: "oss-security-workflows/findings/v1",
  tool: {name: $tool, version: (.descriptor.version // "unknown")},
  scan: $scan,
  slug: "",
  target: {kind: $kind, ref: $ref},
  findings: [.matches[]? | {
    id: .vulnerability.id,
    aliases: ([.relatedVulnerabilities[]?.id] | map(select(. != null)) | unique),
    rule: null,
    severity: (.vulnerability.severity | severity),
    title: title,
    location: {path: (.artifact.locations[0].path | repo_path), line: null},
    package: {
      name: .artifact.name,
      version: .artifact.version,
      type: .artifact.type,
      purl: (.artifact.purl // null),
      fixed_in: (.vulnerability.fix.versions // [])
    },
    fixable: ((.vulnerability.fix.state // "") == "fixed"),
    url: ((.vulnerability.dataSource | https) // ([.vulnerability.urls[]? | https] | first) // null),
    excluded: null
  } | .aliases = (.aliases - [.id])],
  notes: []
}
