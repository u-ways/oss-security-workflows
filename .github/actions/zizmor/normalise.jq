# zizmor json-v1 to a findings document: high, medium, low and informational
# map to HIGH, MEDIUM, LOW and LOW. The location is the finding's primary
# location; zizmor rows are 0-based.
def severity: {"High": "HIGH", "Medium": "MEDIUM", "Low": "LOW", "Informational": "LOW"}[. // ""] // "UNKNOWN";
def https: if (. // "" | tostring | startswith("https://")) then . else null end;
def primary: (first(.locations[]? | select(.symbolic.kind == "Primary")) // .locations[0]);
def path_of: .symbolic.key.Local.given_path // .symbolic.key.Local.verbatim_path // .symbolic.key.Local.path // null;

{
  schema: "oss-security-workflows/findings/v1",
  tool: {name: "zizmor", version: $version},
  scan: "workflow-lint",
  slug: "",
  target: {kind: "repository", ref: $root},
  findings: [.[]? | primary as $loc | {
    id: .ident,
    aliases: [],
    rule: .ident,
    severity: (.determinations.severity | severity),
    title: (.desc + (if ($loc.symbolic.annotation // "") != "" then ": " + $loc.symbolic.annotation else "" end)),
    location: {path: ($loc | path_of | if . == null then null else ltrimstr("./") end), line: (($loc.concrete.location.start_point.row // -1) + 1 | if . == 0 then null else . end)},
    package: null,
    fixable: false,
    url: (.url | https),
    excluded: null
  }],
  notes: []
}
