#!/usr/bin/env bats
# Tests for .github/actions/grant: denied licences are HIGH, missing licences
# LOW, package names and URLs are IDs, the default policy, a caller policy and a
# missing policy file.

load helpers

normalise() { # normalise <native> <wd> [packages json]
  jq --arg wd "$2" --slurpfile packages <(printf '%s\n' "${3:-{\"packages\": []\}}") -f "$OSW_ACTIONS/grant/normalise.jq" "$1"
}

finalise() { # finalise <document file> [active exclusions]
  jq -L "$OSW_LIB" --argjson active "${2:-[]}" \
    'include "findings"; finalise([".oss-security-workflows"]; $active; "licences-fail-on"; "HIGH"; "2026-12-01")' "$1"
}

@test "the planted sample: a GPL-3.0-only dependency is a denied HIGH finding that breaches the default gate" {
  packages='{"packages": [{"name": "@osw-fixtures/gpl-component", "version": "1.0.0", "purl": "pkg:npm/%40osw-fixtures/gpl-component@1.0.0"}]}'
  normalise "$OSW_SAMPLES/grant/licences-planted.native.json" tests/fixtures/licences/planted "$packages" >"$BATS_TEST_TMPDIR/pre.json"
  finalise "$BATS_TEST_TMPDIR/pre.json" >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/grant/licences-planted.golden.json"
  run jq -c '[.findings[] | select(.severity == "HIGH") | [.id, .title, .location.path]], .gate.default.breached' "$BATS_TEST_TMPDIR/doc.json"
  assert_equal "$output" $'[["@osw-fixtures/gpl-component","Denied licence: GPL-3.0-only","tests/fixtures/licences/planted/package-lock.json"]]\ntrue'
}

@test "the clean sample: permissive licences only, so the gate passes" {
  normalise "$OSW_SAMPLES/grant/licences-clean.native.json" tests/fixtures/licences/clean >"$BATS_TEST_TMPDIR/pre.json"
  finalise "$BATS_TEST_TMPDIR/pre.json" >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/grant/licences-clean.golden.json"
  assert_equal "$(jq -c '[.gate.breached, ([.findings[] | select(.severity == "HIGH")] | length)]' "$BATS_TEST_TMPDIR/doc.json")" "[false,0]"
}

@test "a package without a detected licence is LOW and does not breach the default gate" {
  normalise "$OSW_SAMPLES/grant/licences-planted.native.json" tests/fixtures/licences/planted >"$BATS_TEST_TMPDIR/pre.json"
  run jq -c '.findings[] | select(.id == "osw-fixture-licences-planted") | [.severity, .title]' "$BATS_TEST_TMPDIR/pre.json"
  assert_equal "$output" '["LOW","No licence detected"]'
}

@test "an exclusion naming the package URL without its version excludes a denied licence" {
  jq '.run.targets[0].evaluation.findings.packages = [{name: "left-pad", version: "1.3.0", type: "npm", decision: "deny", licenses: [{id: "WTFPL"}], locations: ["/package-lock.json"]}]' \
    "$OSW_SAMPLES/grant/licences-planted.native.json" >"$BATS_TEST_TMPDIR/native.json"
  normalise "$BATS_TEST_TMPDIR/native.json" . '{"packages": [{"name": "left-pad", "version": "1.3.0", "purl": "pkg:npm/left-pad@1.3.0"}]}' >"$BATS_TEST_TMPDIR/pre.json"
  run finalise "$BATS_TEST_TMPDIR/pre.json" '[{"id": "pkg:npm/left-pad", "until": "2027-03-01", "reason": "legal approved"}]'
  assert_equal "$(jq -c '[.findings[0].excluded.by, .gate.breached]' <<<"$output")" '["exclusion",false]'
}

@test "a caller policy that allows only Apache-2.0 denies an MIT dependency (pinned grant)" {
  command -v grant >/dev/null || fail "grant is not installed: run just install-tools"
  printf 'allow:\n  - Apache-2.0\nrequire-license: false\n' >"$BATS_TEST_TMPDIR/grant.yaml"
  osw_run RUNNER_TEMP="$BATS_TEST_TMPDIR/runner" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out" PATH="$PATH" OSW_POLICY="$BATS_TEST_TMPDIR/grant.yaml" \
    OSW_SBOM="$OSW_SAMPLES/grant/licences-clean.sbom.json" OSW_WORKING_DIRECTORY=tests/fixtures/licences/clean "$OSW_ACTIONS/grant/grant.sh" scan
  assert_success
  run jq -c '[.findings[] | select(.severity == "HIGH") | .id] | sort' "$(osw_output_get "$BATS_TEST_TMPDIR/out" document)"
  assert_equal "$output" '["iniconfig","six"]'
}

@test "a missing policy file fails before scanning, naming licences-policy and the path" {
  osw_run OSW_POLICY=.github/missing-grant.yaml "$OSW_ACTIONS/grant/grant.sh" check-policy
  assert_failure
  assert_output_contains "::error title=Security: licences-policy::licences-policy names .github/missing-grant.yaml, which does not exist in the repository."
}

@test "the default policy allows the permissive and weak copyleft licences in the spec and requires no licence" {
  for licence in 0BSD Apache-2.0 BlueOak-1.0.0 BSD-2-Clause BSD-3-Clause BSL-1.0 CC0-1.0 CC-BY-4.0 EPL-2.0 ISC LGPL-2.1-only LGPL-2.1-or-later LGPL-3.0-only LGPL-3.0-or-later MIT MIT-0 MPL-2.0 OFL-1.1 PSF-2.0 Python-2.0 Unicode-3.0 Unicode-DFS-2016 Unlicense X11 Zlib; do
    assert_file_contains "$OSW_ACTIONS/grant/default-policy.yaml" "  - $licence"
  done
  [[ $(yq '.allow | length' "$OSW_ACTIONS/grant/default-policy.yaml") -eq 25 ]]
  assert_equal "$(yq '.["require-license"]' "$OSW_ACTIONS/grant/default-policy.yaml")" false
}
