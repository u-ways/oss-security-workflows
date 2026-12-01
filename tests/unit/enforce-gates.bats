#!/usr/bin/env bats
# Tests for .github/actions/enforce-gates: one error per breached gate or
# duplicate artifact name, and the summary and errors outputs.

load helpers

setup() {
  export RUNNER_TEMP="$BATS_TEST_TMPDIR/runner"
  mkdir -p "$RUNNER_TEMP/osw/gates"
  out="$BATS_TEST_TMPDIR/output"
  : >"$out"
  rf="$OSW_ACTIONS/report-findings/report-findings.sh"
}

enforce() { osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$out" "$OSW_ACTIONS/enforce-gates/enforce-gates.sh"; }

# report <tool> <scan> <document> [NAME=value...]: prepare and publish one tool.
report() {
  local tool=$1 scan=$2 document=$3
  shift 3
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/prepare.out" OSW_TODAY=2027-01-30 OSW_TOOL="$tool" OSW_SCAN="$scan" \
    OSW_DOCUMENT="$document" OSW_SARIF_MODE=none "$@" "$rf" prepare
  assert_success
  osw_run RUNNER_TEMP="$RUNNER_TEMP" OSW_TOOL="$tool" OSW_SCAN="$scan" "$rf" publish
  assert_success
}

@test "no gate records: success and an empty summary" {
  enforce
  assert_success
  assert_equal "$(osw_output_get "$out" summary)" "{}"
  assert_equal "$(osw_output_get "$out" errors)" "[]"
}

@test "a breached gate fails with one error naming the tool, the count, the gate input and the exclusions input" {
  report grype sca "$OSW_SAMPLES/report-findings/grype.pre.json" OSW_FAIL_ON=HIGH
  enforce
  assert_failure
  assert_output_contains "::error title=Security::grype: 2 blocking findings breach sca-fail-on (HIGH). Fix them, or exclude each for a while with sca-exclusions."
  assert_equal "$(osw_output_get "$out" summary | jq -c '.grype | [.gate, .blocking]')" '["failed",2]'
}

@test "two tools in one job: both report, and only the breached one is named" {
  report checkov iac "$OSW_SAMPLES/report-findings/grype.pre.json" OSW_FAIL_ON=HIGH
  jq '.tool.name = "hadolint" | .findings = []' "$OSW_SAMPLES/report-findings/grype.pre.json" >"$BATS_TEST_TMPDIR/hadolint.json"
  report hadolint iac "$BATS_TEST_TMPDIR/hadolint.json" OSW_FAIL_ON=HIGH
  enforce
  assert_failure
  [[ $(grep -c '^::error' <<<"$output") -eq 1 ]]
  assert_output_contains "checkov: 2 blocking findings breach iac-fail-on (HIGH)"
  assert_equal "$(osw_output_get "$out" summary | jq -c 'map_values(.gate)')" '{"checkov":"failed","hadolint":"passed"}'
}

@test "report-only gates pass and say so" {
  report grype sca "$OSW_SAMPLES/report-findings/grype.pre.json"
  enforce
  assert_success
  assert_equal "$(osw_output_get "$out" summary | jq -r '.grype.gate')" report-only
}

@test "a duplicate artifact name fails and tells the caller to set artifact-slug" {
  report grype sca "$OSW_SAMPLES/report-findings/grype.pre.json"
  printf '[{"name":"grype.scan.json","status":"duplicate"}]\n' >"$RUNNER_TEMP/osw/report/grype.scan/uploads.json"
  osw_run RUNNER_TEMP="$RUNNER_TEMP" OSW_TOOL=grype OSW_SCAN=sca "$rf" publish
  enforce
  assert_failure
  assert_output_contains "grype: the artifact grype.scan.json already exists in this run attempt. Give each call of security.yml in one workflow run its own artifact-slug."
  assert_equal "$(osw_output_get "$out" errors | jq 'length')" 1
}

@test "a Scorecard document gated on HIGH with Token-Permissions at 0 fails naming scorecard and scorecard-fail-on" {
  jq -n '{schema: "oss-security-workflows/findings/v1", tool: {name: "scorecard", version: "5.7.0"}, scan: "scorecard", slug: "",
    target: {kind: "repository", ref: "github.com/u-ways/example"}, notes: [],
    findings: [{id: "Token-Permissions", aliases: [], rule: "Token-Permissions", severity: "HIGH", title: "Token-Permissions scored 0/10: detected GitHub workflow tokens with excessive permissions",
      location: null, package: {name: "github.com/u-ways/example", version: null, type: "repository", purl: null, fixed_in: []}, fixable: false,
      url: "https://github.com/ossf/scorecard/blob/main/docs/checks.md#token-permissions", excluded: null}]}' >"$BATS_TEST_TMPDIR/scorecard.json"
  report scorecard scorecard "$BATS_TEST_TMPDIR/scorecard.json" OSW_FAIL_ON=HIGH
  enforce
  assert_failure
  assert_output_contains "scorecard: 1 blocking finding breaches scorecard-fail-on (HIGH). Fix it, or exclude it for a while with scorecard-exclusions."
  assert_equal "$(osw_output_get "$out" errors | jq -r '.[0]' | grep -c 'scorecard-fail-on')" 1
}
