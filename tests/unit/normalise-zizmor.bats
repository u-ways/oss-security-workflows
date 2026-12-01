#!/usr/bin/env bats
# Tests for .github/actions/zizmor: severity mapping, primary locations, the job
# token for online audits, and the nothing-found case.

load helpers

setup() {
  export RUNNER_TEMP="$BATS_TEST_TMPDIR/runner"
  repo="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$repo/svc"
}

normalise() { jq --arg version 1.33.1 --arg root "$2" -f "$OSW_ACTIONS/zizmor/normalise.jq" "$1"; }

scan() {
  osw_use_stubs zizmor
  osw_stub_handler zizmor <<'HANDLER'
[[ $1 == --version ]] && { echo "zizmor 1.33.1"; exit 0; }
echo " INFO audit: zizmor: completed svc/.github/workflows/ci.yml" >&2
echo '[]'
HANDLER
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out" GITHUB_STEP_SUMMARY="$BATS_TEST_TMPDIR/summary" PATH="$PATH" "$@" \
    bash -c 'cd "$0" && exec "$@"' "$repo" "$OSW_ACTIONS/zizmor/zizmor.sh"
}

@test "the stored planted sample normalises to the golden document and SARIF" {
  normalise "$OSW_SAMPLES/zizmor/workflow-lint-planted.native.json" tests/fixtures/workflow-lint/planted >"$BATS_TEST_TMPDIR/pre.json"
  jq -L "$OSW_LIB" 'include "findings"; finalise([".oss-security-workflows"]; []; "workflow-lint-fail-on"; "HIGH"; "2026-12-01")' "$BATS_TEST_TMPDIR/pre.json" >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/zizmor/workflow-lint-planted.golden.json"
  jq -L "$OSW_LIB" 'include "sarif"; to_sarif' "$BATS_TEST_TMPDIR/doc.json" >"$BATS_TEST_TMPDIR/doc.sarif"
  osw_golden "$BATS_TEST_TMPDIR/doc.sarif" "$OSW_SAMPLES/zizmor/workflow-lint-planted.golden.sarif"
}

@test "template injection is HIGH at the interpolating line of the planted workflow" {
  run jq -c '[.findings[] | select(.id == "template-injection") | [.severity, .location.path, .location.line]]' "$OSW_SAMPLES/zizmor/workflow-lint-planted.golden.json"
  assert_equal "$output" '[["HIGH","tests/fixtures/workflow-lint/planted/.github/workflows/triage.yml",13],["HIGH","tests/fixtures/workflow-lint/planted/.github/workflows/triage.yml",15]]'
}

@test "informational findings are LOW" {
  jq '[.[0] | .determinations.severity = "Informational"]' "$OSW_SAMPLES/zizmor/workflow-lint-planted.native.json" >"$BATS_TEST_TMPDIR/native.json"
  run normalise "$BATS_TEST_TMPDIR/native.json" .
  assert_equal "$(jq -r '.findings[0].severity' <<<"$output")" LOW
}

@test "online audits run with the job token, and offline without one" {
  mkdir -p "$repo/svc/.github/workflows"
  scan OSW_ROOT=svc GH_TOKEN=job-token
  assert_success
  assert_file_contains "$STUB_LOG" "zizmor --format json-v1 --no-exit-codes --no-progress svc"
  assert_equal "$(jq -r '.notes[0]' "$(osw_output_get "$BATS_TEST_TMPDIR/out" document)")" "Audited: svc/.github/workflows/ci.yml"
  scan OSW_ROOT=svc
  assert_file_contains "$STUB_LOG" "--offline svc"
}

@test "a root without workflows reports that none were found and passes" {
  scan OSW_ROOT=svc
  assert_success
  assert_file_contains "$BATS_TEST_TMPDIR/summary" "zizmor: no workflows were found"
  refute_file_contains "$STUB_LOG" "json-v1"
}
