#!/usr/bin/env bats
# Tests for .github/actions/grype: severity and fix-state mapping, CVE IDs with
# aliases, repository-relative locations and the derived SARIF, against the
# stored sample and golden files.

load helpers

normalise() { # normalise <native> <wd> [tool] [kind]
  jq --arg wd "$2" --arg tool "${3:-grype}" --arg scan sca --arg kind "${4:-repository}" --arg ref "$2" \
    -f "$OSW_ACTIONS/grype/normalise.jq" "$1"
}

finalise() { # finalise <document> <gate input> <fail-on>: the published document
  jq -L "$OSW_LIB" --arg input "$2" --arg fail "$3" \
    'include "findings"; finalise([".oss-security-workflows"]; []; $input; $fail; "2026-12-01")' "$1"
}

@test "the stored sample normalises to the golden document and SARIF" {
  normalise "$OSW_SAMPLES/grype/sca-planted.native.json" tests/fixtures/sca/planted >"$BATS_TEST_TMPDIR/pre.json"
  finalise "$BATS_TEST_TMPDIR/pre.json" sca-fail-on "HIGH|fixed" >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/grype/sca-planted.golden.json"
  jq -L "$OSW_LIB" 'include "sarif"; to_sarif' "$BATS_TEST_TMPDIR/doc.json" >"$BATS_TEST_TMPDIR/doc.sarif"
  osw_golden "$BATS_TEST_TMPDIR/doc.sarif" "$OSW_SAMPLES/grype/sca-planted.golden.sarif"
  run jq -r -L "$OSW_LIB" 'include "findings"; schema_problems[]' "$BATS_TEST_TMPDIR/doc.json"
  assert_equal "$output" ""
}

@test "the derived SARIF has ruleId CVE-2020-1747 at the planted requirements.txt" {
  run jq -r '.runs[0].results[] | select(.ruleId == "CVE-2020-1747") | .locations[0].physicalLocation.artifactLocation.uri' "$OSW_SAMPLES/grype/sca-planted.golden.sarif"
  assert_equal "$output" tests/fixtures/sca/planted/requirements.txt
}

@test "the CVE is the id and the GHSA an alias, with the fixed version and fix state" {
  run jq -c '.findings[] | select(.id == "CVE-2020-1747") | [.aliases, .severity, .package.name, .package.fixed_in, .fixable]' "$OSW_SAMPLES/grype/sca-planted.golden.json"
  assert_equal "$output" '[["GHSA-6757-jp84-gxfx"],"CRITICAL","pyyaml",["5.3.1"],true]'
}

@test "the planted lockfiles have High or Critical findings for both pyyaml and lodash and breach the default gate" {
  run jq -c '[.findings[] | select(.severity == "HIGH" or .severity == "CRITICAL") | .package.name] | unique' "$OSW_SAMPLES/grype/sca-planted.golden.json"
  assert_equal "$output" '["lodash","pyyaml"]'
  assert_equal "$(jq -c '.gate.default.breached' "$OSW_SAMPLES/grype/sca-planted.golden.json")" true
}

@test "Negligible maps to LOW, Unknown to UNKNOWN, and a fix state other than fixed is not fixable" {
  jq -n '{descriptor: {version: "0.0.0"}, matches: [
    {vulnerability: {id: "CVE-1", severity: "Negligible", fix: {state: "not-fixed", versions: []}}, artifact: {name: "a", version: "1", type: "deb", locations: [{path: "/var/lib/dpkg/status"}]}},
    {vulnerability: {id: "GHSA-aaaa-bbbb-cccc", severity: "Unknown", fix: {state: "wont-fix"}}, relatedVulnerabilities: [], artifact: {name: "b", version: "2", type: "npm", locations: []}}]}' >"$BATS_TEST_TMPDIR/native.json"
  run normalise "$BATS_TEST_TMPDIR/native.json" "" grype-image image
  assert_equal "$(jq -c '[.findings[] | [.severity, .fixable, .location.path]]' <<<"$output")" '[["LOW",false,"var/lib/dpkg/status"],["UNKNOWN",false,null]]'
  assert_equal "$(jq -r '.tool.name' <<<"$output")" grype-image
}

@test "a repository at the root keeps syft's paths without a prefix" {
  run normalise "$OSW_SAMPLES/grype/sca-planted.native.json" .
  assert_equal "$(jq -r '[.findings[].location.path] | unique | join(",")' <<<"$output")" "package-lock.json,requirements.txt"
}
