# actionlint JSON to a findings document: credentials findings are HIGH,
# shellcheck and pyflakes findings LOW, and every other kind MEDIUM.
def severity: if . == "credentials" then "HIGH" elif (. == "shellcheck" or . == "pyflakes") then "LOW" else "MEDIUM" end;

{
  schema: "oss-security-workflows/findings/v1",
  tool: {name: "actionlint", version: $version},
  scan: "workflow-lint",
  slug: "",
  target: {kind: "repository", ref: $root},
  findings: [.[]? | {
    id: .kind,
    aliases: [],
    rule: .kind,
    severity: (.kind | severity),
    title: .message,
    location: {path: (.filepath | ltrimstr("./")), line: .line},
    package: null,
    fixable: false,
    url: "https://github.com/rhysd/actionlint/blob/main/docs/checks.md",
    excluded: null
  }],
  notes: []
}
