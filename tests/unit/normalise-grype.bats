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

@test "an image finding is never excluded by a repository path that matches its path inside the image" {
  jq -n '{descriptor: {version: "0.0.0"}, matches: [
    {vulnerability: {id: "CVE-2020-1747", severity: "Critical", fix: {state: "fixed", versions: ["5.3.1"]}},
     artifact: {name: "pyyaml", version: "5.3", type: "python", locations: [{path: "/app/lib/python3.12/site-packages/PyYAML-5.3.dist-info/METADATA"}]}}]}' >"$BATS_TEST_TMPDIR/native.json"
  jq --arg wd "" --arg tool grype-image --arg scan container-scan --arg kind image --arg ref ghcr.io/u-ways/example:1 \
    -f "$OSW_ACTIONS/grype/normalise.jq" "$BATS_TEST_TMPDIR/native.json" >"$BATS_TEST_TMPDIR/pre.json"
  run jq -c -L "$OSW_LIB" \
    'include "findings"; finalise(["app", ".oss-security-workflows"]; []; "container-scan-fail-on"; "CRITICAL|fixed"; "2026-12-01") | [.findings[0].location.path, .findings[0].excluded, .gate.breached, .gate.blocking]' \
    "$BATS_TEST_TMPDIR/pre.json"
  assert_success
  assert_equal "$output" '["app/lib/python3.12/site-packages/PyYAML-5.3.dist-info/METADATA",null,true,1]'
}

@test "a repository finding under the same path is still excluded by path" {
  run jq -c -L "$OSW_LIB" \
    'include "findings"; finalise(["tests/fixtures"]; []; "sca-fail-on"; "HIGH|fixed"; "2026-12-01") | [(.findings | map(.excluded.by) | unique), .gate.breached]' \
    <(normalise "$OSW_SAMPLES/grype/sca-planted.native.json" tests/fixtures/sca/planted)
  assert_equal "$output" '[["path"],false]'
}

@test "grype gets an empty configuration from outside the workspace and the notes name a .grype.yaml it ignored" {
  repo="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$repo"
  printf 'ignore:\n  - vulnerability: CVE-2020-1747\ndb:\n  update-url: https://example.invalid/listing.json\n' >"$repo/.grype.yaml"
  osw_use_stubs grype
  osw_stub_handler grype <<'HANDLER'
for arg in "$@"; do
  case $arg in json=*) printf '{"descriptor": {"version": "0.122.1"}, "matches": []}\n' >"${arg#json=}" ;; esac
done
HANDLER
  osw_run RUNNER_TEMP="$BATS_TEST_TMPDIR/runner" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out" PATH="$PATH" OSW_SBOM=/dev/null OSW_SCAN=sca \
    bash -c 'cd "$0" && exec "$@"' "$repo" "$OSW_ACTIONS/grype/grype.sh"
  assert_success
  config="$BATS_TEST_TMPDIR/runner/osw/config/grype.yaml"
  assert_file_contains "$STUB_LOG" "grype -c $config sbom:/dev/null --by-cve"
  assert_equal "$(tr -d '[:space:]' <"$config")" ""
  assert_equal "$(jq -r '.notes[0]' "$(osw_output_get "$BATS_TEST_TMPDIR/out" document)")" \
    "grype ignored .grype.yaml: configuration files in the scanned repository are never loaded. Exclude findings with sca-exclusions."
}
