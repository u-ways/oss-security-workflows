# gitleaks' merged report to a findings document. Every secret is CRITICAL. The
# finding id is the gitleaks fingerprint of the kept finding, and the
# working-tree form <file>:<rule>:<line> is always an alias, so one exclusion in
# that form covers the same file, rule and line in both scans. gitleaks runs
# with --redact, so no secret value is ever read here.
{
  schema: "oss-security-workflows/findings/v1",
  tool: {name: "gitleaks", version: $version},
  scan: "secrets",
  slug: "",
  target: {kind: "repository", ref: $ref},
  findings: [.[] | {
    id: .Fingerprint,
    aliases: (["\(.File):\(.RuleID):\(.StartLine)"] - [.Fingerprint]),
    rule: .RuleID,
    severity: "CRITICAL",
    title: (.Description + (if (.Commit // "") != "" then " (commit \(.Commit[0:7]))" else "" end)),
    location: {path: .File, line: .StartLine},
    package: null,
    fixable: false,
    url: null,
    excluded: null
  }],
  notes: []
}
