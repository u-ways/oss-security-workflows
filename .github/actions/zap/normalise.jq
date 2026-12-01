# The reduced ZAP report to a findings document: one finding per alert. ZAP
# risk High, Medium and Low map to HIGH, MEDIUM and LOW; Informational alerts
# and alerts with False Positive confidence are UNKNOWN. A finding is located
# by location.endpoint: the first instance's method and URL path, without host
# or query, which is never a file and never matched against exclude-paths.
# $ref: the image under test.

def severity:
  if (.confidence // "") == "0" then "UNKNOWN"
  else {"3": "HIGH", "2": "MEDIUM", "1": "LOW"}[.riskcode // ""] // "UNKNOWN" end;

def endpoint:
  (.instances[0] // {}) as $i
  | ($i.uri // "" | sub("^[A-Za-z][A-Za-z0-9+.-]*://[^/?#]*"; "") | sub("[?#].*$"; "")) as $path
  | "\($i.method // "GET") \(if $path == "" then "/" else $path end)";

def https_url: [(.reference // "") | match("https://[^<>\"\\s]+"; "g").string] | first // null;

{
  schema: "oss-security-workflows/findings/v1",
  tool: {name: "zap", version: (.["@version"] // "unknown")},
  scan: "zap",
  slug: "",
  target: {kind: "image", ref: $ref},
  findings: [.site[]?.alerts[]? | {
    id: (.alertRef // .pluginid),
    aliases: ([.pluginid] - [.alertRef // .pluginid] | map(select(. != null))),
    rule: .pluginid,
    severity: severity,
    title: (.alert // .name // .pluginid),
    location: {endpoint: endpoint},
    package: null,
    fixable: false,
    url: https_url,
    excluded: null
  }],
  notes: []
}
