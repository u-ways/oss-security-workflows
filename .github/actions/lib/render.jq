# Markdown for the step summary and the sticky pull request comment, rendered
# from a finalised findings document. Every value from a report is escaped:
# & < > | [ ] and backticks are neutralised, so report text cannot form HTML,
# links or images; a zero-width space after every @ stops mentions; line breaks
# become spaces, fields are cut to 200 characters, and only https links are
# kept. A body stays below 60,000 characters and says when it was truncated.
#
# $ctx: {label, marker, slug, server_url, repository, head_sha, run_url, workflow_sha}
# Needs: include "gate"; (run jq with -L on this directory).

include "gate";

def md_limit: 60000;
def md_rows: 50;

def md_cut: tostring | if length > 200 then .[0:199] + "…" else . end;
def md_escape:
  tostring
  | gsub("[\r\n\t]+"; " ")
  | gsub("&"; "&amp;") | gsub("<"; "&lt;") | gsub(">"; "&gt;")
  | gsub("\\|"; "\\|") | gsub("`"; "&#96;")
  | gsub("\\["; "&#91;") | gsub("]"; "&#93;") | gsub("@"; "@&#8203;");
def md_text: md_cut | md_escape;
# md_code: an inline code span; md_cell_code also escapes | for table cells.
def md_code: "`" + (md_cut | gsub("[\r\n\t]+"; " ") | gsub("`"; "'")) + "`";
def md_cell_code: md_code | gsub("\\|"; "\\|");
def md_url: gsub(" "; "%20") | gsub("\\("; "%28") | gsub("\\)"; "%29") | gsub("<"; "%3C") | gsub(">"; "%3E") | gsub("\""; "%22");
def md_link($text; $url):
  if ($url // "" | tostring | test("^https://[^\\s]+$")) then "[\($text)](\($url | md_url))" else $text end;
def short_sha: (. // "") | tostring | .[0:7];
def plural($n; $one; $many): "\($n) \(if $n == 1 then $one else $many end)";

# file_url($ctx): the location at the pull request head commit, or null. An
# image finding's path lies inside the image, so it is never linked.
def file_url($ctx):
  if ($ctx.target_kind // "") != "image" and ($ctx.repository // "") != "" and ($ctx.head_sha // "") != "" and (.location.path // null) != null then
    "\($ctx.server_url)/\($ctx.repository)/blob/\($ctx.head_sha)/\(.location.path)" + (if .location.line != null then "#L\(.location.line)" else "" end)
  else null end;

def location_cell($ctx):
  if .package != null then
    (.package.name + " " + (.package.version // "") | md_text)
    + (if (.location.path // null) != null then " · " + md_link(.location.path | md_cell_code; file_url($ctx)) else "" end)
  elif (.location.path // null) != null then
    ((.location.path + (if .location.line != null then ":\(.location.line)" else "" end)) | md_text) as $text
    | md_link($text; file_url($ctx))
  elif (.location.endpoint // null) != null then
    # An endpoint of a scanned service (ZAP) is text, never a link to a file.
    .location.endpoint | md_text
  else "—" end;

def status_cell($fail_on):
  if .excluded.by == "path" then "excluded by path " + (.excluded.path | md_cell_code)
  elif .excluded.by == "exclusion" then "excluded until \(.excluded.until)"
  elif gate_blocking($fail_on) then "**blocking**"
  else "not blocking" end;

def finding_row($ctx; $fail_on):
  "| \(.severity) | \(md_link(.id | md_text; .url)) | \(location_cell($ctx)) | \((.package.fixed_in // []) | if length > 0 then (join(", ") | md_text) else "—" end) | \(.title | md_text) | \(status_cell($fail_on)) |";

def callout:
  . as $doc
  | ($doc.counts.critical + $doc.counts.high + $doc.counts.medium + $doc.counts.low + $doc.counts.unknown) as $active
  | ($doc.gate.input | sub("-fail-on$"; "-exclusions")) as $exclusions
  | if $doc.gate.breached then
      "> [!CAUTION]\n> \(plural($doc.gate.blocking; "finding breaches"; "findings breach")) the gate \($doc.gate.fail_on | md_code) (\($doc.gate.input | md_code)). \(if $doc.gate.blocking == 1 then "Fix it, or exclude it" else "Fix them, or exclude each" end) for a while with \($exclusions | md_code)."
    elif $active > 0 then
      "> [!WARNING]\n> \(plural($active; "active finding"; "active findings")), none breaching "
      + (if $doc.gate.fail_on == "" then "(report only: \($doc.gate.input | md_code) is empty)" else "the gate \($doc.gate.fail_on | md_code) (\($doc.gate.input | md_code))" end) + "."
    elif $doc.counts.excluded > 0 then
      "> [!NOTE]\n> No active findings; \(plural($doc.counts.excluded; "finding is"; "findings are")) excluded."
    else
      "> [!NOTE]\n> No findings."
    end
  + (if $doc.gate.fail_on == "" and $doc.gate.default.breached then
      "\n> Report only: \(plural($doc.gate.default.blocking; "finding"; "findings")) would breach the default gate \($doc.gate.default.fail_on | md_code); set \($doc.gate.input | md_code) to enforce it."
    else "" end);

def body($ctx; $rows):
  . as $doc
  | ($ctx + {target_kind: ($doc.target.kind // "")}) as $ctx
  | ([$doc.findings[] | select(.excluded == null)] + [$doc.findings[] | select(.excluded != null)]) as $ordered
  | ($ordered | length) as $total
  | [
      (if $ctx.marker then "<!-- oss-security-workflows:\($doc.tool.name)\(if ($ctx.slug // "") != "" then ":" + $ctx.slug else "" end) -->" else empty end),
      "### \($ctx.label): \($doc.tool.name) \($doc.tool.version | md_text)",
      "Target \($doc.target.ref | md_code) · commit \($ctx.head_sha | short_sha | md_code) · "
        + (if $doc.gate.fail_on == "" then "report only (\($doc.gate.input | md_code) is empty)" else "gate \($doc.gate.fail_on | md_code) (\($doc.gate.input | md_code))" end),
      "",
      ($doc | callout),
      "",
      "| Critical | High | Medium | Low | Unknown | Excluded |",
      "|---:|---:|---:|---:|---:|---:|",
      "| \($doc.counts.critical) | \($doc.counts.high) | \($doc.counts.medium) | \($doc.counts.low) | \($doc.counts.unknown) | \($doc.counts.excluded) |",
      (if ($doc.notes | length) > 0 then "", ($doc.notes[] | "- " + md_text) else empty end),
      (if $total > 0 then
        "",
        "<details><summary>Findings (\($total), showing up to \(md_rows))</summary>",
        "",
        "| Severity | ID | Package or location | Fixed in | Title | Status |",
        "|---|---|---|---|---|---|",
        ($ordered[0:$rows][] | finding_row($ctx; $doc.gate.fail_on)),
        (if $rows < ([$total, md_rows] | min) then "", "Truncated to \(plural($rows; "row"; "rows")) to stay within GitHub's size limit; the run summary and the report artifacts hold every finding." else empty end),
        "",
        "</details>"
      else empty end),
      "",
      "\(md_link("Run summary"; $ctx.run_url)) · oss-security-workflows \($ctx.workflow_sha | short_sha | md_code)"
    ]
  | join("\n");

# render($ctx): the Markdown body, fitted below the size limit.
def render($ctx):
  def fit($rows): body($ctx; $rows) as $b | if ($b | length) >= md_limit and $rows > 0 then fit(($rows / 2) | floor) else $b end;
  fit(md_rows);
