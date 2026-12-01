# hadolint JSON to a findings document: error is HIGH, warning MEDIUM, info and
# style LOW, except where severity-map.json ($map) overrides a rule (DL3002, the
# last user being root, is HIGH).
def level: {"error": "HIGH", "warning": "MEDIUM", "info": "LOW", "style": "LOW"}[.] // "UNKNOWN";
def rule_url:
  if startswith("DL") then "https://github.com/hadolint/hadolint/wiki/\(.)"
  elif startswith("SC") then "https://www.shellcheck.net/wiki/\(.)"
  else null end;

{
  schema: "oss-security-workflows/findings/v1",
  tool: {name: "hadolint", version: $version},
  scan: "iac",
  slug: "",
  target: {kind: "repository", ref: $wd},
  findings: [.[]? | {
    id: .code,
    aliases: [],
    rule: .code,
    severity: ($map.rules[.code] // (.level | level)),
    title: .message,
    location: {path: (.file | ltrimstr("./")), line: .line},
    package: null,
    fixable: false,
    url: (.code | rule_url),
    excluded: null
  }],
  notes: []
}
