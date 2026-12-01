#!/usr/bin/env bats
# Tests for .github/actions/lib/gate.jq and findings.jq: the gate grammar, the
# |fixed filter, report-only defaults, UNKNOWN findings and exclusion marking.

load helpers

problem() {
  jq -rn -L "$OSW_LIB" --arg input "$1" --arg value "$2" 'include "gate"; $value | gate_problem($input) // ""'
}

# finding <id> <severity> <fixable> [path]
finding() {
  jq -nc --arg id "$1" --arg sev "$2" --argjson fixable "$3" --arg path "${4:-requirements.txt}" \
    '{id: $id, aliases: [], rule: null, severity: $sev, title: "t", location: {path: $path, line: null}, package: null, fixable: $fixable, url: null, excluded: null}'
}

# doc <finding json...>: a pre-exclusion document.
doc() {
  jq -sc '{schema: "oss-security-workflows/findings/v1", tool: {name: "grype", version: "0.0.0"}, scan: "sca", slug: "", target: {kind: "repository", ref: "."}, findings: ., notes: []}' <<<"$*"
}

finalise() { # finalise <doc> <input> <fail-on> [prefixes json] [active json]
  jq -c -L "$OSW_LIB" --arg input "$2" --arg fail "$3" --argjson prefixes "${4:-[]}" --argjson active "${5:-[]}" \
    'include "findings"; finalise($prefixes; $active; $input; $fail; "2027-01-30")' <<<"$1"
}

@test "valid gate values have no problem, case-insensitive" {
  for value in CRITICAL HIGH MEDIUM LOW high "" " Medium "; do
    assert_equal "$(problem sast-fail-on "$value")" ""
  done
  assert_equal "$(problem sca-fail-on "high|FIXED")" ""
  assert_equal "$(problem container-scan-fail-on "CRITICAL|fixed")" ""
}

@test "an invalid gate value names the input and lists the accepted values and the empty value" {
  run problem sca-fail-on SEVERE
  assert_output_contains "sca-fail-on must be one of CRITICAL, HIGH, MEDIUM, LOW (case-insensitive), optionally followed by |fixed, or empty for report only; got \"SEVERE\"."
}

@test "|fixed on a scan that does not support it lists the inputs that accept it" {
  run problem sast-fail-on "HIGH|fixed"
  assert_equal "$output" "sast-fail-on does not accept |fixed; only the inputs whose findings carry fixed-version data do: sca-fail-on, osv-scanner-fail-on, container-scan-fail-on."
}

@test "the fixed filter passes when the only High finding has no fixed version" {
  d=$(doc "$(finding CVE-1 HIGH false)")
  run finalise "$d" sca-fail-on "HIGH|fixed"
  assert_equal "$(jq -c '.gate | {fail_on, breached, blocking}' <<<"$output")" '{"fail_on":"HIGH|fixed","breached":false,"blocking":0}'
}

@test "the fixed filter blocks a fixable High finding" {
  d=$(doc "$(finding CVE-1 HIGH true)")
  run finalise "$d" sca-fail-on "HIGH|fixed"
  assert_equal "$(jq -c '.gate.breached' <<<"$output")" "true"
}

@test "report only: an empty gate never breaches but records the default gate" {
  d=$(doc "$(finding CVE-1 HIGH true)")
  run finalise "$d" sca-fail-on ""
  assert_equal "$(jq -c '.gate' <<<"$output")" '{"input":"sca-fail-on","fail_on":"","breached":false,"blocking":0,"default":{"fail_on":"HIGH|fixed","breached":true,"blocking":1}}'
}

@test "findings at or above the level block; lower ones do not" {
  d=$(doc "$(finding A CRITICAL false)" "$(finding B HIGH false)" "$(finding C MEDIUM false)" "$(finding D LOW false)")
  assert_equal "$(finalise "$d" iac-fail-on HIGH | jq -c '.gate.blocking')" 2
  assert_equal "$(finalise "$d" iac-fail-on LOW | jq -c '.gate.blocking')" 4
  assert_equal "$(finalise "$d" iac-fail-on CRITICAL | jq -c '.gate.blocking')" 1
}

@test "UNKNOWN findings never fail a gate" {
  d=$(doc "$(finding A UNKNOWN true)")
  assert_equal "$(finalise "$d" sca-fail-on LOW | jq -c '.gate.breached')" false
}

@test "an active exclusion matched by an alias excludes the finding and it does not breach" {
  f=$(finding GHSA-xxxx-yyyy-zzzz HIGH true | jq -c '.aliases = ["CVE-2026-1234"]')
  run finalise "$(doc "$f")" sca-fail-on "HIGH|fixed" '[]' '[{"id": "CVE-2026-1234", "until": "2027-01-31", "reason": "waiting for upstream"}]'
  assert_equal "$(jq -c '.findings[0].excluded' <<<"$output")" '{"by":"exclusion","until":"2027-01-31","reason":"waiting for upstream"}'
  assert_equal "$(jq -c '[.gate.breached, .counts.excluded, .counts.high]' <<<"$output")" '[false,1,0]'
}

@test "a finding under an excluded path is excluded by path and does not breach" {
  f=$(finding generic-api-key CRITICAL false tests/fixtures/secrets/planted/settings.py)
  run finalise "$(doc "$f")" secrets-fail-on HIGH '["tests/fixtures", ".oss-security-workflows"]'
  assert_equal "$(jq -c '.findings[0].excluded' <<<"$output")" '{"by":"path","path":"tests/fixtures"}'
  assert_equal "$(jq -c '.gate.breached' <<<"$output")" false
}

@test "a finding at services/api/tests/x.py is excluded by the entry services/api/tests" {
  f=$(finding X HIGH false services/api/tests/x.py)
  run finalise "$(doc "$f")" sast-fail-on HIGH '["services/api/tests"]'
  assert_equal "$(jq -r '.findings[0].excluded.by' <<<"$output")" path
}

@test "findings are sorted by severity, then id, path and line, and counted" {
  d=$(doc "$(finding Z LOW false)" "$(finding B HIGH false b.txt)" "$(finding A HIGH false)" "$(finding B HIGH false a.txt)")
  run finalise "$d" iac-fail-on HIGH
  assert_equal "$(jq -c '[.findings[] | [.id, .location.path]]' <<<"$output")" '[["A","requirements.txt"],["B","a.txt"],["B","b.txt"],["Z","requirements.txt"]]'
  assert_equal "$(jq -c '.counts' <<<"$output")" '{"critical":0,"high":3,"medium":0,"low":1,"unknown":0,"excluded":0}'
}

@test "a finalised document passes the schema checks and a broken one does not" {
  run finalise "$(doc "$(finding A HIGH false)")" iac-fail-on HIGH
  assert_equal "$(jq -c -L "$OSW_LIB" 'include "findings"; schema_problems' <<<"$output")" "[]"
  broken=$(jq -c '.findings[0].severity = "SEVERE" | .findings[0].location.path = "/abs"' <<<"$output")
  run jq -r -L "$OSW_LIB" 'include "findings"; schema_problems[]' <<<"$broken"
  assert_output_contains "finding 0 has severity SEVERE" "finding 0 location must be repository-relative"
}

@test "every scan has a default gate and only sca, container-scan and osv-scanner default to |fixed" {
  run jq -c -n -L "$OSW_LIB" 'include "gate"; [default_gates | to_entries[] | select(.value | endswith("|fixed")) | .key]'
  assert_equal "$output" '["sca-fail-on","container-scan-fail-on","osv-scanner-fail-on"]'
  run jq -c -n -L "$OSW_LIB" 'include "gate"; default_gates | keys | length'
  assert_equal "$output" 12
  assert_equal "$(problem osv-scanner-fail-on "MEDIUM|fixed")" ""
}

@test "|fixed counts an unfixable malicious-package finding, whose fixable stays false" {
  f=$(finding MAL-2025-20690 CRITICAL false package-lock.json | jq -c '.title = "Malicious package: flatmap-stream"')
  run finalise "$(doc "$f")" osv-scanner-fail-on "HIGH|fixed"
  assert_equal "$(jq -c '[.gate.breached, .gate.blocking, .findings[0].fixable]' <<<"$output")" '[true,1,false]'
  f=$(finding GHSA-x CRITICAL false package-lock.json | jq -c '.title = "Malicious-looking package"')
  run finalise "$(doc "$f")" osv-scanner-fail-on "HIGH|fixed"
  assert_equal "$(jq -c '.gate.breached' <<<"$output")" false
}

@test "zap-fail-on rejects CRITICAL and suggests HIGH; other levels are valid" {
  run problem zap-fail-on CRITICAL
  assert_output_contains "zap-fail-on does not accept CRITICAL" "use HIGH"
  for value in HIGH medium LOW ""; do
    assert_equal "$(problem zap-fail-on "$value")" ""
  done
  assert_equal "$(problem codeql-fail-on CRITICAL)" ""
}
