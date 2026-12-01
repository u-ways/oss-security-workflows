# SARIF 2.1.0 for Code Scanning, derived from a finalised findings document, plus
# helpers for tools whose native SARIF is used. Excluded findings carry a
# suppressions entry in the SARIF artifact; for_upload drops every suppressed
# result, because Code Scanning opens alerts for them anyway (spike S3).

def sarif_information_uri($tool):
  {
    "grype": "https://github.com/anchore/grype",
    "grype-image": "https://github.com/anchore/grype",
    "gitleaks": "https://github.com/gitleaks/gitleaks",
    "hadolint": "https://github.com/hadolint/hadolint",
    "zizmor": "https://docs.zizmor.sh",
    "actionlint": "https://github.com/rhysd/actionlint",
    "dependency-review": "https://docs.github.com/en/rest/dependency-graph/dependency-review",
    "osv-scanner": "https://google.github.io/osv-scanner/",
    "codeql": "https://codeql.github.com",
    "trufflehog": "https://github.com/trufflesecurity/trufflehog"
  }[$tool] // "https://github.com/u-ways/oss-security-workflows";

# The security-severity score Code Scanning reads for each level.
def sarif_score: {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0"}[.] // null;
def sarif_level: {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning"}[.] // "note";
def https_or_null: if (. // "" | tostring | startswith("https://")) then . else null end;

def sarif_suppression:
  if . == null then null
  elif .by == "path" then [{kind: "external", status: "accepted", justification: "excluded by path \(.path)"}]
  else [{kind: "external", status: "accepted", justification: ("excluded until \(.until)" + (if (.reason // "") != "" then ": \(.reason)" else "" end))}]
  end;

def sarif_message:
  .title + (if .package != null then " (\(.package.name)@\(.package.version // "unknown"))" else "" end);

# to_sarif: the derived SARIF of a finalised findings document.
def to_sarif:
  . as $doc
  | {
      "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
      version: "2.1.0",
      runs: [{
        tool: {driver: {
          name: $doc.tool.name,
          version: $doc.tool.version,
          informationUri: sarif_information_uri($doc.tool.name),
          rules: ([$doc.findings[] | {
            id,
            name: .id,
            shortDescription: {text: .title},
            helpUri: (.url | https_or_null),
            properties: ({tags: ["security"]} + (if (.severity | sarif_score) != null then {"security-severity": (.severity | sarif_score)} else {} end))
          } | with_entries(select(.value != null))] | unique_by(.id))
        }},
        results: [$doc.findings[] | {
          ruleId: .id,
          level: (.severity | sarif_level),
          message: {text: sarif_message},
          locations: (if (.location.path // null) != null then
            [{physicalLocation: {artifactLocation: {uri: .location.path}, region: {startLine: (.location.line // 1)}}}]
            else [] end),
          suppressions: (.excluded | sarif_suppression)
        } | with_entries(select(.value != null))]
      }]
    };

# rewrite_uris($prefix): prefix relative artifact URIs with a directory (for
# native SARIF written relative to the working directory).
def rewrite_uris($prefix):
  if $prefix == "" or $prefix == "." then .
  else
    (.. | objects | select(has("artifactLocation")) | .artifactLocation.uri) |= (
      if (. // "" | test("^[a-z]+:")) then . else ($prefix + "/" + (ltrimstr("./") | ltrimstr("/"))) end)
  end;

def sarif_under($prefix): . as $p | $prefix == "." or $p == $prefix or ($p | startswith($prefix + "/"));

# mark_native($prefixes; $active): add suppressions to native SARIF results under
# an excluded path, or whose rule ID is actively excluded.
def mark_native($prefixes; $active):
  .runs |= map(.results |= map(
    . as $r
    | ($r.locations[0].physicalLocation.artifactLocation.uri // "") as $uri
    | (first($prefixes[] | select(. as $x | $uri | sarif_under($x))) // null) as $path
    | (first($active[] | select(.id == $r.ruleId)) // null) as $exclusion
    | if $path != null then .suppressions = ((.suppressions // []) + ({by: "path", path: $path} | sarif_suppression))
      elif $exclusion != null then .suppressions = ((.suppressions // []) + ($exclusion + {by: "exclusion"} | sarif_suppression))
      else . end));

# for_upload: the SARIF without suppressed results, for Code Scanning.
def for_upload:
  .runs |= map(.results |= map(select((.suppressions // []) | length == 0)));

# sarif_rule_ids: the rule IDs of results that are not suppressed in source.
def sarif_rule_ids:
  [.runs[].results[] | select(((.suppressions // []) | map(.kind) | index("inSource")) == null) | .ruleId] | unique;
