#!/usr/bin/env bats
# Tests for .github/actions/osv-scanner: the normaliser against the stored
# OSV-Scanner reports and golden files, malicious packages, severity fallbacks,
# the exit codes and flags (stubbed osv-scanner), the ignored osv-scanner.toml
# and the merge of sca-exclusions into osv-scanner-exclusions.

load helpers

root=/home/runner/work/example/example

normalise() { # normalise <native> <ref>
  jq -L "$OSW_LIB" --arg root "$root" --arg ref "$2" --arg version 2.7.1 -f "$OSW_ACTIONS/osv-scanner/normalise.jq" "$1"
}

finalise() { # finalise <document> <fail-on> [prefixes json] [active json] [today]
  jq -L "$OSW_LIB" --arg fail "$2" --argjson prefixes "${3:-[\".oss-security-workflows\"]}" --argjson active "${4:-[]}" --arg today "${5:-2026-12-01}" \
    'include "findings"; finalise($prefixes; $active; "osv-scanner-fail-on"; $fail; $today)' "$1"
}

setup() {
  osw_use_stubs osv-scanner
  workspace="$BATS_TEST_TMPDIR/workspace"
  mkdir -p "$workspace/tests/fixtures/osv-scanner/planted"
  out="$BATS_TEST_TMPDIR/output"
  : >"$out"
}

# scan [NAME=value...]: run osv-scanner.sh in the workspace with a stub that
# records its arguments, writes STUB_NATIVE to --output-file and exits STUB_EXIT.
scan() {
  osw_stub_handler osv-scanner <<'HANDLER'
if [[ $1 == --version ]]; then echo "osv-scanner version: 2.7.1"; exit 0; fi
output=""
while [[ $# -gt 0 ]]; do
  case $1 in
    --output-file) output=$2; shift 2 ;;
    --config) cp "$2" "$STUB_CONFIG_COPY"; printf '%s\n' "$2" >"$STUB_CONFIG_PATH"; shift 2 ;;
    *) shift ;;
  esac
done
[[ -z ${STUB_NATIVE:-} || -z $output ]] || cp "$STUB_NATIVE" "$output"
exit "${STUB_EXIT:-0}"
HANDLER
  osw_run RUNNER_TEMP="$BATS_TEST_TMPDIR/runner" GITHUB_OUTPUT="$out" GITHUB_STEP_SUMMARY="$BATS_TEST_TMPDIR/summary" \
    GITHUB_WORKSPACE="$workspace" PATH="$PATH" STUB_LOG="$STUB_LOG" STUB_OSV_SCANNER_HANDLER="$STUB_OSV_SCANNER_HANDLER" \
    STUB_CONFIG_COPY="$BATS_TEST_TMPDIR/config-copy" STUB_CONFIG_PATH="$BATS_TEST_TMPDIR/config-path" \
    OSW_WORKING_DIRECTORY=tests/fixtures/osv-scanner/planted "$@" \
    bash -c 'cd "$0" && exec "$1"' "$workspace" "$OSW_ACTIONS/osv-scanner/osv-scanner.sh"
}

@test "the stored planted report normalises to the golden document and SARIF" {
  normalise "$OSW_SAMPLES/osv-scanner/planted.native.json" tests/fixtures/osv-scanner/planted >"$BATS_TEST_TMPDIR/pre.json"
  finalise "$BATS_TEST_TMPDIR/pre.json" "HIGH|fixed" >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/osv-scanner/planted.golden.json"
  jq -L "$OSW_LIB" 'include "sarif"; to_sarif' "$BATS_TEST_TMPDIR/doc.json" >"$BATS_TEST_TMPDIR/doc.sarif"
  osw_golden "$BATS_TEST_TMPDIR/doc.sarif" "$OSW_SAMPLES/osv-scanner/planted.golden.sarif"
  run jq -r -L "$OSW_LIB" 'include "findings"; schema_problems[]' "$BATS_TEST_TMPDIR/doc.json"
  assert_equal "$output" ""
  assert_equal "$(jq -c '[.findings[].id] | unique' "$BATS_TEST_TMPDIR/doc.json")" "$(jq -c '[.runs[0].results[].ruleId] | unique' "$BATS_TEST_TMPDIR/doc.sarif")"
}

@test "a MAL- advisory is CRITICAL with a Malicious package title, breaches |fixed and keeps fixable false" {
  run jq -c '.findings[] | select(.id == "MAL-2025-20690") | [.severity, .title, .fixable, .package.name, .package.version]' "$OSW_SAMPLES/osv-scanner/planted.golden.json"
  assert_equal "$output" '["CRITICAL","Malicious package: flatmap-stream",false,"flatmap-stream","0.1.1"]'
  assert_equal "$(jq -c '.gate | [.breached, .default.breached]' "$OSW_SAMPLES/osv-scanner/planted.golden.json")" '[true,true]'
  # The malicious finding alone breaches HIGH|fixed.
  jq '.findings |= map(select(.id == "MAL-2025-20690")) | del(.counts, .gate, .evaluated_on)' "$OSW_SAMPLES/osv-scanner/planted.golden.json" >"$BATS_TEST_TMPDIR/mal.json"
  assert_equal "$(finalise "$BATS_TEST_TMPDIR/mal.json" "HIGH|fixed" | jq -c '[.gate.breached, .findings[0].fixable]')" '[true,false]'
}

@test "jinja2 2.10 has a HIGH, fixable finding with GHSA-462w-v97r-4m45 among its ID and aliases, at the repository-relative lockfile" {
  run jq -c '.findings[] | select(([.id] + .aliases) | index("GHSA-462w-v97r-4m45")) | [.id, .aliases, .severity, .fixable, .package.fixed_in, .location.path]' "$OSW_SAMPLES/osv-scanner/planted.golden.json"
  assert_equal "$output" '["PYSEC-2019-217",["CVE-2019-10906","GHSA-462w-v97r-4m45"],"HIGH",true,["2.10.1"],"tests/fixtures/osv-scanner/planted/requirements.txt"]'
}

@test "the severity falls back from the CVSS score to the database severity, MODERATE reading as MEDIUM, then to UNKNOWN" {
  jq '.results[1].packages[0].groups[0].max_severity = "7.5"' "$OSW_SAMPLES/osv-scanner/planted.native.json" >"$BATS_TEST_TMPDIR/n.json"
  assert_equal "$(normalise "$BATS_TEST_TMPDIR/n.json" x | jq -r '.findings[] | select(.id == "PYSEC-2019-217") | .severity')" HIGH
  jq '.results[1].packages[0].groups[0].max_severity = "" | (.results[1].packages[0].vulnerabilities[] | select(.id == "GHSA-462w-v97r-4m45") | .database_specific.severity) = "MODERATE"' \
    "$OSW_SAMPLES/osv-scanner/planted.native.json" >"$BATS_TEST_TMPDIR/n.json"
  assert_equal "$(normalise "$BATS_TEST_TMPDIR/n.json" x | jq -r '.findings[] | select(.id == "PYSEC-2019-217") | .severity')" MEDIUM
  jq '.results[1].packages[0].groups[0].max_severity = "" | (.results[1].packages[0].vulnerabilities[] | select(.id == "PYSEC-2019-217" or .id == "GHSA-462w-v97r-4m45") | .database_specific) = {}' \
    "$OSW_SAMPLES/osv-scanner/planted.native.json" >"$BATS_TEST_TMPDIR/n.json"
  normalise "$BATS_TEST_TMPDIR/n.json" x | jq '.findings |= map(select(.id == "PYSEC-2019-217"))' >"$BATS_TEST_TMPDIR/pre.json"
  assert_equal "$(finalise "$BATS_TEST_TMPDIR/pre.json" LOW | jq -c '[.findings[0].severity, .gate.breached]')" '["UNKNOWN",false]'
}

@test "the clean report normalises to no findings" {
  normalise "$OSW_SAMPLES/osv-scanner/clean.native.json" tests/fixtures/osv-scanner/clean >"$BATS_TEST_TMPDIR/pre.json"
  assert_equal "$(finalise "$BATS_TEST_TMPDIR/pre.json" "HIGH|fixed" | jq -c '[(.findings | length), .gate.breached]')" '[0,false]'
}

@test "an sca-exclusions line covers the OSV-Scanner finding through its CVE alias" {
  normalise "$OSW_SAMPLES/osv-scanner/planted.native.json" tests/fixtures/osv-scanner/planted >"$BATS_TEST_TMPDIR/pre.json"
  run finalise "$BATS_TEST_TMPDIR/pre.json" "HIGH|fixed" '[".oss-security-workflows"]' '[{"id": "CVE-2019-10906", "until": "2026-12-31", "reason": ""}]'
  assert_equal "$(jq -c '.findings[] | select(.id == "PYSEC-2019-217") | .excluded.by' <<<"$output")" '"exclusion"'
}

@test "findings under an excluded fixture path are excluded by path and the gate passes" {
  normalise "$OSW_SAMPLES/osv-scanner/planted.native.json" tests/fixtures/osv-scanner/planted >"$BATS_TEST_TMPDIR/pre.json"
  run finalise "$BATS_TEST_TMPDIR/pre.json" "HIGH|fixed" '["tests/fixtures", ".oss-security-workflows"]'
  assert_equal "$(jq -c '[([.findings[] | select(.excluded.by != "path")] | length), .gate.breached]' <<<"$output")" '[0,false]'
}

@test "the scan resolves nothing, runs no call analysis and reads an empty configuration outside the workspace" {
  scan STUB_NATIVE="$OSW_SAMPLES/osv-scanner/planted.native.json" STUB_EXIT=1
  assert_success
  assert_file_contains "$STUB_LOG" "osv-scanner scan source --recursive --no-resolve --no-call-analysis=all --config" "--format json" "tests/fixtures/osv-scanner/planted"
  config=$(cat "$BATS_TEST_TMPDIR/config-path")
  [[ $config == "$BATS_TEST_TMPDIR/runner/"* && $config != "$workspace"* ]] || fail "the configuration $config is not outside the workspace"
  [[ ! -s $BATS_TEST_TMPDIR/config-copy ]] || fail "the configuration is not empty"
  document=$(osw_output_get "$out" document)
  assert_equal "$(jq -r '.tool.version' "$document")" 2.7.1
  assert_equal "$(jq -r '.findings[] | select(.id == "MAL-2025-20690") | .title' "$document")" "Malicious package: flatmap-stream"
}

@test "exit code 0 passes with no findings" {
  scan STUB_NATIVE="$OSW_SAMPLES/osv-scanner/clean.native.json" STUB_EXIT=0
  assert_success
  assert_equal "$(jq '.findings | length' "$(osw_output_get "$out" document)")" 0
}

@test "exit code 128 (no lockfiles) passes with a warning and a summary line" {
  scan STUB_EXIT=128
  assert_success
  assert_output_contains "::warning title=Security::OSV-Scanner found no lockfiles or manifests it recognises in tests/fixtures/osv-scanner/planted"
  assert_file_contains "$BATS_TEST_TMPDIR/summary" "OSV-Scanner found no lockfiles in \`tests/fixtures/osv-scanner/planted\`."
  assert_equal "$(jq -c '[(.findings | length), .notes[0]]' "$(osw_output_get "$out" document)")" '[0,"OSV-Scanner found no lockfiles in tests/fixtures/osv-scanner/planted."]'
}

@test "any other exit code fails as a scanner error, not as findings" {
  scan STUB_EXIT=127
  assert_failure
  assert_output_contains "OSV-Scanner failed with exit code 127. This is a scanner error, not a finding."
}

@test "an osv-scanner.toml in the repository is ignored and named in the notes, and its ignored finding stays active" {
  mkdir -p "$workspace/tests/fixtures/osv-scanner/ignored"
  printf '[[IgnoredVulns]]\nid = "GHSA-462w-v97r-4m45"\n' >"$workspace/tests/fixtures/osv-scanner/ignored/osv-scanner.toml"
  scan STUB_NATIVE="$OSW_SAMPLES/osv-scanner/ignored.native.json" STUB_EXIT=1 OSW_WORKING_DIRECTORY=tests/fixtures/osv-scanner/ignored
  assert_success
  document=$(osw_output_get "$out" document)
  sed "s#$workspace#$root#g" "$document" >"$BATS_TEST_TMPDIR/pre.json"
  finalise "$BATS_TEST_TMPDIR/pre.json" "HIGH|fixed" >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/osv-scanner/ignored.golden.json"
  assert_equal "$(jq -c '.findings[] | select(.aliases | index("GHSA-462w-v97r-4m45")) | .excluded' "$BATS_TEST_TMPDIR/doc.json")" null
  assert_equal "$(jq -r '.notes[0]' "$BATS_TEST_TMPDIR/doc.json")" \
    "OSV-Scanner ignored tests/fixtures/osv-scanner/ignored/osv-scanner.toml: its ignore rules would hide findings with no expiry. Exclude findings with osv-scanner-exclusions or sca-exclusions instead."
}

merge() { # merge <sca-exclusions> <osv-scanner-exclusions>
  : >"$out"
  osw_run GITHUB_OUTPUT="$out" OSW_SCA_EXCLUSIONS="$1" OSW_OSV_SCANNER_EXCLUSIONS="$2" "$OSW_ACTIONS/osv-scanner/merge-exclusions.sh"
}

@test "the same ID in both inputs gives one line from osv-scanner-exclusions, and other sca-exclusions lines are tagged with their input" {
  merge $'CVE-2019-10906,2027-01-10\nGHSA-x,2027-02-01,other' $'# OSV only\nCVE-2019-10906,2027-01-20,from osv'
  assert_success
  assert_equal "$(osw_output_get "$out" exclusions)" $'# OSV only\nCVE-2019-10906,2027-01-20,from osv\nGHSA-x,2027-02-01,other'
  assert_equal "$(osw_output_get "$out" exclusions-sources)" '{"GHSA-x":"sca-exclusions"}'
}

@test "the merged exclusions exclude the finding until the osv-scanner-exclusions date and name no sca-exclusions expiry" {
  merge 'CVE-2019-10906,2027-01-10' 'CVE-2019-10906,2027-01-20'
  merged=$(osw_output_get "$out" exclusions)
  sources=$(osw_output_get "$out" exclusions-sources)
  run bash -c 'source "$1/common.sh"; source "$1/exclusions.sh"; osw_exclusions_check osv-scanner-exclusions "$2"' _ "$OSW_LIB" "$merged"
  assert_success
  normalise "$OSW_SAMPLES/osv-scanner/planted.native.json" tests/fixtures/osv-scanner/planted >"$BATS_TEST_TMPDIR/pre.json"
  osw_run RUNNER_TEMP="$BATS_TEST_TMPDIR/runner" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/rf-out" OSW_TODAY=2027-01-15 OSW_TOOL=osv-scanner OSW_SCAN=osv-scanner \
    OSW_DOCUMENT="$BATS_TEST_TMPDIR/pre.json" OSW_EXCLUSIONS="$merged" OSW_EXCLUSIONS_SOURCES="$sources" OSW_FAIL_ON="HIGH|fixed" \
    "$OSW_ACTIONS/report-findings/report-findings.sh" prepare
  assert_success
  refute_output_contains "sca-exclusions"
  json=$(osw_output_get "$BATS_TEST_TMPDIR/rf-out" json)
  assert_equal "$(jq -c '.findings[] | select(.id == "PYSEC-2019-217") | .excluded' "$json")" '{"by":"exclusion","until":"2027-01-20","reason":""}'
}
