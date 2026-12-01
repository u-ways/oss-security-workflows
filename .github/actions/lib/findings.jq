# The normalised findings document (schema oss-security-workflows/findings/v1):
# schema checks, path and exclusion marking, a deterministic sort, counts and
# the gate. Needs: include "gate"; (run jq with -L on this directory).

include "gate";

def findings_schema: "oss-security-workflows/findings/v1";
def finding_keys: ["aliases", "excluded", "fixable", "id", "location", "package", "rule", "severity", "title", "url"];

# schema_problems: a list of problems; empty when the document is valid.
def schema_problems:
  [
    (if .schema != findings_schema then "schema must be \(findings_schema)" else empty end),
    (if (.tool.name | type) != "string" or (.tool.version | type) != "string" then "tool needs name and version strings" else empty end),
    (if (.scan | type) != "string" then "scan must be a string" else empty end),
    (if (.target.kind | type) != "string" then "target needs a kind" else empty end),
    (if (.findings | type) != "array" then "findings must be an array" else empty end),
    (.findings // [] | to_entries[] | .key as $i | .value as $f
      | (if ($f | keys) != finding_keys then "finding \($i) must have exactly the keys \(finding_keys | join(", "))" else empty end),
        (if ($f.id | type) != "string" or $f.id == "" then "finding \($i) needs an id" else empty end),
        (if ($f.aliases | type) != "array" then "finding \($i) aliases must be an array" else empty end),
        (if ($f.severity | IN(severity_order[]) | not) then "finding \($i) has severity \($f.severity)" else empty end),
        (if ($f.fixable | type) != "boolean" then "finding \($i) fixable must be a boolean" else empty end),
        (if $f.excluded != null and ($f.excluded.by | IN("path", "exclusion") | not) then "finding \($i) excluded must be null or a marker" else empty end),
        (if ($f.location == null and $f.package == null) then "finding \($i) needs a location or a package" else empty end),
        (if ($f.location.path // "" | startswith("/")) then "finding \($i) location must be repository-relative" else empty end)),
    (if .counts != null and (.counts | keys) != ["critical", "excluded", "high", "low", "medium", "unknown"] then "counts has the wrong keys" else empty end)
  ];

# under($prefix): true when the input path is the prefix or lies under it.
def under($prefix): . as $p | $prefix == "." or $p == $prefix or ($p | startswith($prefix + "/"));

# mark_paths($prefixes): findings whose location lies under a prefix are excluded by path.
# Only location.path is matched: a location.endpoint (an HTTP method and URL path
# of a scanned service) is never a file, so exclude-paths never covers it.
def mark_paths($prefixes):
  .findings |= map(
    if .excluded == null and (.location.path // null) != null then
      .location.path as $p
      | (first($prefixes[] | select(. as $x | $p | under($x))) // null) as $hit
      | if $hit != null then .excluded = {by: "path", path: $hit} else . end
    else . end);

# mark_exclusions($active): findings whose id or an alias equals an active
# exclusion's ID are excluded until its date.
def mark_exclusions($active):
  .findings |= map(
    if .excluded == null then
      ([.id] + (.aliases // [])) as $ids
      | (first($active[] | select(.id as $x | $ids | index($x) != null)) // null) as $hit
      | if $hit != null then .excluded = {by: "exclusion", until: $hit.until, reason: ($hit.reason // "")} else . end
    else . end);

def sort_findings:
  .findings |= sort_by((.severity | severity_rank), .id, (.location.path // ""), (.location.line // 0), (.location.endpoint // ""), (.package.name // ""), (.package.version // ""));

def count_findings:
  .counts = {
    critical: ([.findings[] | select(.excluded == null and .severity == "CRITICAL")] | length),
    high: ([.findings[] | select(.excluded == null and .severity == "HIGH")] | length),
    medium: ([.findings[] | select(.excluded == null and .severity == "MEDIUM")] | length),
    low: ([.findings[] | select(.excluded == null and .severity == "LOW")] | length),
    unknown: ([.findings[] | select(.excluded == null and .severity == "UNKNOWN")] | length),
    excluded: ([.findings[] | select(.excluded != null)] | length)
  };

# finalise($prefixes; $active; $input; $fail_on; $today): the published document.
# Path exclusions apply to repository findings only: an image finding's location
# is a path inside the image, which a repository prefix must never exclude.
def finalise($prefixes; $active; $input; $fail_on; $today):
  (if .target.kind == "image" then . else mark_paths($prefixes) end)
  | mark_exclusions($active)
  | sort_findings
  | count_findings
  | .evaluated_on = $today
  | .gate = gate_record($input; $fail_on)
  | .notes = (.notes // [])
  | {schema, tool, scan, slug, target, evaluated_on, findings, counts, gate, notes};
