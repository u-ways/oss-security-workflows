# Opengrep JSON (run with --no-rewrite-rule-ids) to a findings document. The
# severity comes from the rule's metadata.security-severity score with Code
# Scanning's thresholds (cvss.jq); a rule without a valid score falls back to its
# level: ERROR is HIGH, WARNING MEDIUM and INFO LOW. Inline-suppressed
# (nosemgrep) results never reach the JSON report.
include "cvss";

def level_severity: {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}[. // ""] // "UNKNOWN";
def https: if (. // "" | tostring | startswith("https://")) then . else null end;

{
  schema: "oss-security-workflows/findings/v1",
  tool: {name: "opengrep", version: (.version // "unknown")},
  scan: "sast",
  slug: "",
  target: {kind: "repository", ref: $ref},
  findings: [.results[]? | {
    id: .check_id,
    aliases: [],
    rule: .check_id,
    severity: (if (.extra.metadata["security-severity"] | cvss_valid) then (.extra.metadata["security-severity"] | cvss_level) else (.extra.severity | level_severity) end),
    title: ((.extra.message // .check_id) | split("\n")[0]),
    location: {path: .path, line: .start.line},
    package: null,
    fixable: false,
    url: (([.extra.metadata.references[]? | https] | first) // (.extra.metadata.source | https)),
    excluded: null
  }],
  notes: []
}
