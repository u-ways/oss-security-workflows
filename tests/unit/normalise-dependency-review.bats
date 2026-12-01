#!/usr/bin/env bats
# Tests for .github/actions/dependency-review with stored compare API answers: a
# High advisory, a moderate advisory, a 403 unavailable answer and a 500 error.

load helpers

setup() {
  osw_use_stubs gh
  export RUNNER_TEMP="$BATS_TEST_TMPDIR/runner"
  out="$BATS_TEST_TMPDIR/output"
  summary="$BATS_TEST_TMPDIR/summary.md"
}

# answer <file> [http status]: the stubbed gh prints the stored answer, and fails
# like gh does for an HTTP error.
answer() {
  osw_stub_handler gh <<HANDLER
cat "$1"
if [[ -n "${2:-}" ]]; then
  echo "gh: \$(jq -r .message "$1") (HTTP $2)" >&2
  exit 1
fi
HANDLER
}

review() {
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$out" GITHUB_STEP_SUMMARY="$summary" PATH="$PATH" OSW_REPOSITORY=u-ways/example \
    OSW_BASE_SHA=1111111111111111111111111111111111111111 OSW_HEAD_SHA=2222222222222222222222222222222222222222 "$OSW_ACTIONS/dependency-review/dependency-review.sh"
}

finalise() {
  jq -L "$OSW_LIB" 'include "findings"; finalise([".oss-security-workflows"]; []; "dependency-review-fail-on"; "HIGH"; "2026-12-01")' "$1"
}

@test "a pull request adding a package with a High advisory: the GHSA ID is HIGH at the manifest, and the SARIF has the same ID" {
  answer "$OSW_SAMPLES/dependency-review/added-high.native.json"
  review
  assert_success
  assert_file_contains "$STUB_LOG" "gh api repos/u-ways/example/dependency-graph/compare/1111111111111111111111111111111111111111...2222222222222222222222222222222222222222"
  finalise "$(osw_output_get "$out" document)" >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/dependency-review/added-high.golden.json"
  jq -L "$OSW_LIB" 'include "sarif"; to_sarif' "$BATS_TEST_TMPDIR/doc.json" >"$BATS_TEST_TMPDIR/doc.sarif"
  osw_golden "$BATS_TEST_TMPDIR/doc.sarif" "$OSW_SAMPLES/dependency-review/added-high.golden.sarif"
  assert_equal "$(jq -c '[.findings[] | [.id, .severity, .location.path]]' "$BATS_TEST_TMPDIR/doc.json")" '[["GHSA-6757-jp84-gxfx","HIGH","spike/sca/requirements.txt"],["GHSA-8q59-q68h-6hv4","HIGH","spike/sca/requirements.txt"]]'
  assert_equal "$(jq -c '.gate.breached' "$BATS_TEST_TMPDIR/doc.json")" true
}

@test "a moderate advisory is MEDIUM and passes the default gate; removed packages are not findings" {
  answer "$OSW_SAMPLES/dependency-review/added-moderate.native.json"
  review
  assert_success
  run finalise "$(osw_output_get "$out" document)"
  assert_equal "$(jq -c '[.findings[] | [.id, .severity]], .gate.breached' <<<"$output")" $'[["GHSA-29mw-wpgm-hmr9","MEDIUM"]]\nfalse'
}

@test "the stored real answer with critical advisories maps them to CRITICAL" {
  answer "$OSW_SAMPLES/dependency-review/added-critical.native.json"
  review
  assert_equal "$(jq -c '[.findings[].severity] | unique' "$(osw_output_get "$out" document)")" '["CRITICAL"]'
}

@test "a 403 answer: a notice, a summary that the review is not available on this repository, and success" {
  answer "$OSW_SAMPLES/dependency-review/unavailable-403.json" 403
  review
  assert_success
  assert_output_contains "::notice title=Security::Dependency review is not available on this repository"
  assert_file_contains "$summary" "not available on this repository"
  assert_equal "$(osw_output_get "$out" available)" false
  assert_equal "$(jq -c '[(.findings | length), .notes[0]]' "$(osw_output_get "$out" document)")" '[0,"Dependency review is not available on this repository."]'
}

@test "a 500 answer fails, naming the compare API" {
  answer "$OSW_SAMPLES/dependency-review/error-500.json" 500
  review
  assert_failure
  assert_output_contains "The dependency graph compare API failed for 1111111...2222222"
}
