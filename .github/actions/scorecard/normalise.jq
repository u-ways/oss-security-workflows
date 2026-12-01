# Scorecard JSON to a findings document: one finding per check that scored below
# 10, with the check's documented risk ($map) as its severity. A check that
# scored -1 (inconclusive, for example with a token that cannot read the rules)
# is UNKNOWN, which no gate counts, and marked inconclusive. Findings concern
# the repository, not a file.
def https: if (. // "" | tostring | startswith("https://")) then . else null end;

.repo as $repo
| {
    schema: "oss-security-workflows/findings/v1",
    tool: {name: "scorecard", version: (.scorecard.version // "unknown" | ltrimstr("v"))},
    scan: "scorecard",
    slug: "",
    target: {kind: "repository", ref: $repo.name},
    findings: [.checks[]? | select(.score < 10) | {
      id: .name,
      aliases: [],
      rule: .name,
      severity: (if .score < 0 then "UNKNOWN" else ($map.checks[.name] // "UNKNOWN") end),
      title: (if .score < 0 then "\(.name) is inconclusive: \(.reason)" else "\(.name) scored \(.score)/10: \(.reason)" end),
      location: null,
      package: {name: $repo.name, version: ($repo.commit // "" | .[0:7]), type: "repository", purl: null, fixed_in: []},
      fixable: false,
      url: (.documentation.url | https),
      excluded: null
    }],
    notes: []
  }
