#!/usr/bin/env bats
# Tests for .github/actions/scorecard: risk levels for checks below 10, nothing
# for checks at 10, inconclusive checks at -1, and token selection.

load helpers

normalise() { jq --argjson map "$(cat "$OSW_ACTIONS/scorecard/risk-map.json")" -f "$OSW_ACTIONS/scorecard/normalise.jq" "$1"; }

finalise() { # finalise <document file> <fail-on>
  jq -L "$OSW_LIB" --arg fail "$2" 'include "findings"; finalise([".oss-security-workflows"]; []; "scorecard-fail-on"; $fail; "2026-12-01")' "$1"
}

@test "the stored public repository sample normalises to the golden document" {
  normalise "$OSW_SAMPLES/scorecard/public-repo.native.json" >"$BATS_TEST_TMPDIR/pre.json"
  finalise "$BATS_TEST_TMPDIR/pre.json" "" >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/scorecard/public-repo.golden.json"
}

@test "one finding per check below 10 and none for checks at 10" {
  run normalise "$OSW_SAMPLES/scorecard/public-repo.native.json"
  assert_equal "$(jq -r '[.findings[].id] | index("License")' <<<"$output")" null
  assert_equal "$(jq -r '[.findings[].id] | index("Binary-Artifacts")' <<<"$output")" null
  assert_equal "$(jq '.findings | length' <<<"$output")" "$(jq '[.checks[] | select(.score < 10)] | length' "$OSW_SAMPLES/scorecard/public-repo.native.json")"
}

@test "risk levels: CRITICAL, HIGH, MEDIUM and LOW checks" {
  run normalise "$OSW_SAMPLES/scorecard/dangerous.native.json"
  assert_equal "$(jq -c '[.findings[] | select(.id | IN("Dangerous-Workflow", "Token-Permissions", "SAST", "CI-Tests")) | [.id, .severity]] | sort' <<<"$output")" \
    '[["CI-Tests","LOW"],["Dangerous-Workflow","CRITICAL"],["SAST","MEDIUM"],["Token-Permissions","HIGH"]]'
}

@test "a Dangerous-Workflow at 0 is CRITICAL and the default report-only gate does not breach" {
  normalise "$OSW_SAMPLES/scorecard/dangerous.native.json" >"$BATS_TEST_TMPDIR/pre.json"
  run finalise "$BATS_TEST_TMPDIR/pre.json" ""
  assert_equal "$(jq -c '[(.findings[] | select(.id == "Dangerous-Workflow") | .severity), .gate.breached]' <<<"$output")" '["CRITICAL",false]'
}

@test "Branch-Protection at -1 is UNKNOWN, marked inconclusive, and breaches no gate, even LOW" {
  jq '.checks |= map(select(.name == "Branch-Protection"))' "$OSW_SAMPLES/scorecard/dangerous.native.json" >"$BATS_TEST_TMPDIR/native.json"
  normalise "$BATS_TEST_TMPDIR/native.json" >"$BATS_TEST_TMPDIR/pre.json"
  run finalise "$BATS_TEST_TMPDIR/pre.json" HIGH
  assert_equal "$(jq -c '[.findings[0].severity, (.findings[0].title | startswith("Branch-Protection is inconclusive")), .gate.breached]' <<<"$output")" '["UNKNOWN",true,false]'
  run finalise "$BATS_TEST_TMPDIR/pre.json" LOW
  assert_equal "$(jq -c '[.counts.unknown, .gate.breached, .gate.blocking]' <<<"$output")" '[1,false,0]'
}

@test "the job token is used without SCORECARD_TOKEN, and SCORECARD_TOKEN when set" {
  osw_use_stubs scorecard
  osw_stub_handler scorecard <<HANDLER
printf '%s\n' "\$GITHUB_AUTH_TOKEN" >"$BATS_TEST_TMPDIR/token"
cat "$OSW_SAMPLES/scorecard/public-repo.native.json"
HANDLER
  osw_run RUNNER_TEMP="$BATS_TEST_TMPDIR/runner" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out" PATH="$PATH" OSW_REPOSITORY=u-ways/example OSW_TOKEN=job-token \
    OSW_SCORECARD_TOKEN=scorecard-token "$OSW_ACTIONS/scorecard/scorecard.sh"
  assert_success
  assert_equal "$(cat "$BATS_TEST_TMPDIR/token")" scorecard-token
  osw_run RUNNER_TEMP="$BATS_TEST_TMPDIR/runner" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out" PATH="$PATH" OSW_REPOSITORY=u-ways/example OSW_TOKEN=job-token \
    "$OSW_ACTIONS/scorecard/scorecard.sh"
  assert_success
  assert_equal "$(cat "$BATS_TEST_TMPDIR/token")" job-token
  assert_file_contains "$STUB_LOG" "scorecard --repo=github.com/u-ways/example --format=json --show-details"
}

@test "the risk map covers every check in the stored output" {
  local missing
  missing=$(jq -r --slurpfile map "$OSW_ACTIONS/scorecard/risk-map.json" '.checks[].name | select(($map[0].checks[.] // null) == null)' "$OSW_SAMPLES/scorecard/public-repo.native.json")
  [[ -z $missing ]] || fail "checks without a risk level: $missing"
}
