# checkov JSON (an object, or an array with one object per framework) to a
# findings document. Severities come from severity-map.json ($map); unmapped
# failed checks are MEDIUM. checkov runs from the working directory ($wd), so
# its "/<file>" paths are made repository-relative.
def repo_path:
  ltrimstr("/") | ltrimstr("./") as $p | if $wd == "" or $wd == "." then $p else ($wd | rtrimstr("/")) + "/" + $p end;
def https: if (. // "" | tostring | startswith("https://")) then . else null end;

{
  schema: "oss-security-workflows/findings/v1",
  tool: {name: "checkov", version: $version},
  scan: "iac",
  slug: "",
  target: {kind: "repository", ref: $wd},
  findings: [(if type == "array" then .[] else . end) | .results.failed_checks[]? | {
    id: .check_id,
    aliases: [],
    rule: .check_id,
    severity: ($map.checks[.check_id] // "MEDIUM"),
    title: (.check_name + (if (.resource // "") != "" then " (\(.resource))" else "" end)),
    location: {path: (.file_path | repo_path), line: (.file_line_range[0] // null)},
    package: null,
    fixable: false,
    url: (.guideline | https),
    excluded: null
  }],
  notes: []
}
