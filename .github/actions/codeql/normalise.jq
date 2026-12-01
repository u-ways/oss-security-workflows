# CodeQL SARIF (one run per language) to a findings document. Each result's
# severity comes from its rule's security-severity score with Code Scanning's
# thresholds (cvss.jq); a rule without one gives an UNKNOWN finding titled
# "Code quality: ", which never gates. Rules sit in tool.driver.rules, or in
# tool.extensions[].rules when the result's rule names a toolComponent.
# Needs: include "cvss"; (run jq with -L on the lib directory).
# $ref: the scanned working directory. $version: the CodeQL CLI version.

include "cvss";

def https: if (. // "" | tostring | startswith("https://")) then . else null end;

# rule_of($run): the rule object a result refers to, or null.
def rule_of($run):
  . as $r
  | if ($r.rule.toolComponent.index // null) != null then
      $run.tool.extensions[$r.rule.toolComponent.index].rules[$r.rule.index // -1]
    elif ($r.rule.index // $r.ruleIndex // null) != null then
      $run.tool.driver.rules[$r.rule.index // $r.ruleIndex]
    else null end
  | if . != null and .id == $r.ruleId then .
    else first(($run.tool.driver.rules // [])[], ($run.tool.extensions // [])[].rules[]? | select(.id == $r.ruleId)) // null
    end;

{
  schema: "oss-security-workflows/findings/v1",
  tool: {name: "codeql", version: $version},
  scan: "codeql",
  slug: "",
  target: {kind: "repository", ref: $ref},
  findings: [.runs[]? as $run | $run.results[]? | rule_of($run) as $rule
    | ($rule.properties["security-severity"] // null) as $score
    | (($rule.shortDescription.text // .message.text // .ruleId) | split("\n")[0]) as $text
    | {
        id: .ruleId,
        aliases: [],
        rule: .ruleId,
        severity: (if ($score | cvss_valid) then ($score | cvss_level) else "UNKNOWN" end),
        title: (if ($score | cvss_valid) then $text else "Code quality: \($text)" end),
        location: {path: .locations[0].physicalLocation.artifactLocation.uri, line: (.locations[0].physicalLocation.region.startLine // null)},
        package: null,
        fixable: false,
        url: ($rule.helpUri | https),
        excluded: null
      }],
  notes: []
}
