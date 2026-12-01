#!/usr/bin/env bats
# Tests for .github/actions/opengrep: bare rule IDs, severities from scores and
# levels, the rule-ID clash check, and the built-in ignore list note.

load helpers

setup() {
  export RUNNER_TEMP="$BATS_TEST_TMPDIR/runner"
  repo="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$repo/src"
}

normalise() { jq -L "$OSW_LIB" --arg ref "$2" -f "$OSW_ACTIONS/opengrep/normalise.jq" "$1"; }

# scan [NAME=value...]: run opengrep.sh from the temporary repository with a
# stubbed opengrep that writes empty reports.
scan() {
  osw_use_stubs opengrep
  osw_stub_handler opengrep <<'HANDLER'
for arg in "$@"; do
  case $arg in
    --json-output=*) printf '{"version": "2.0.0", "results": [], "errors": [], "paths": {"scanned": []}}\n' >"${arg#--json-output=}" ;;
    --sarif-output=*) printf '{"runs": [{"results": [{"ruleId": "x", "suppressions": [{"kind": "inSource"}]}]}]}\n' >"${arg#--sarif-output=}" ;;
  esac
done
HANDLER
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out" GITHUB_STEP_SUMMARY="$BATS_TEST_TMPDIR/summary" PATH="$PATH" \
    OSW_WORKING_DIRECTORY=src "$@" bash -c 'cd "$0" && exec "$@"' "$repo" "$OSW_ACTIONS/opengrep/opengrep.sh"
}

@test "the stored planted sample normalises to the golden document and marked SARIF" {
  normalise "$OSW_SAMPLES/opengrep/sast-planted.native.json" tests/fixtures/sast/planted >"$BATS_TEST_TMPDIR/pre.json"
  jq -L "$OSW_LIB" 'include "findings"; finalise([".oss-security-workflows"]; []; "sast-fail-on"; "HIGH"; "2026-12-01")' "$BATS_TEST_TMPDIR/pre.json" >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/opengrep/sast-planted.golden.json"
  jq -L "$OSW_LIB" 'include "sarif"; mark_native([".oss-security-workflows"]; [])' "$OSW_SAMPLES/opengrep/sast-planted.native.sarif" >"$BATS_TEST_TMPDIR/doc.sarif"
  osw_golden "$BATS_TEST_TMPDIR/doc.sarif" "$OSW_SAMPLES/opengrep/sast-planted.golden.sarif"
}

@test "rule IDs are bare, as written in the rule file" {
  run jq -r '[.findings[].id] | sort | join(",")' "$OSW_SAMPLES/opengrep/sast-planted.golden.json"
  assert_equal "$output" "fixture-print-call,js-child-process-exec-dynamic,python-subprocess-shell-true"
}

@test "a scored rule takes its severity from the score; an unscored caller rule from its level" {
  run jq -c '[.findings[] | [.id, .severity]] | sort' "$OSW_SAMPLES/opengrep/sast-planted.golden.json"
  assert_equal "$output" '[["fixture-print-call","MEDIUM"],["js-child-process-exec-dynamic","HIGH"],["python-subprocess-shell-true","HIGH"]]'
}

@test "a score of 8.0 makes a WARNING rule HIGH; levels map when there is no valid score" {
  jq -n '{version: "2.0.0", results: [
    {check_id: "a", path: "x.py", start: {line: 1}, extra: {severity: "WARNING", message: "a", metadata: {"security-severity": "8.0"}}},
    {check_id: "b", path: "x.py", start: {line: 2}, extra: {severity: "ERROR", message: "b", metadata: {"security-severity": "HIGH"}}},
    {check_id: "c", path: "x.py", start: {line: 3}, extra: {severity: "INFO", message: "c", metadata: {}}},
    {check_id: "d", path: "x.py", start: {line: 4}, extra: {severity: "WARNING", message: "d"}}]}' >"$BATS_TEST_TMPDIR/native.json"
  run normalise "$BATS_TEST_TMPDIR/native.json" .
  assert_equal "$(jq -c '[.findings[] | .severity]' <<<"$output")" '["HIGH","HIGH","LOW","MEDIUM"]'
}

@test "the planted report has no finding on the nosemgrep line, and the SARIF marks it suppressed in source" {
  run jq -c '[.findings[] | select(.location.line == 21)]' "$OSW_SAMPLES/opengrep/sast-planted.golden.json"
  assert_equal "$output" "[]"
  run jq -c '[.runs[0].results[] | select(.locations[0].physicalLocation.region.startLine == 21) | .suppressions[0].kind]' "$OSW_SAMPLES/opengrep/sast-planted.native.sarif"
  assert_equal "$output" '["inSource"]'
}

@test "a caller rule that reuses a default rule ID fails before scanning, naming both files" {
  mkdir -p "$repo/.opengrep"
  printf 'rules:\n  - id: python-weak-hash\n    message: m\n    languages: [python]\n    severity: INFO\n    pattern: x()\n' >"$repo/.opengrep/custom.yaml"
  scan OSW_SAST_RULES=.opengrep/custom.yaml
  assert_failure
  assert_output_contains "The rule ID python-weak-hash in .opengrep/custom.yaml is also the ID of the default rule .github/actions/opengrep/rules/python/python-weak-hash.yaml."
  refute_file_contains "$STUB_LOG" "opengrep scan"
}

@test "two caller rules sharing an ID fail, naming both files" {
  mkdir -p "$repo/rules"
  printf 'rules:\n  - id: mine\n    message: m\n    languages: [python]\n    severity: INFO\n    pattern: x()\n' | tee "$repo/rules/a.yaml" >"$repo/rules/b.yaml"
  scan OSW_SAST_RULES=rules
  assert_failure
  assert_output_contains "The rule ID mine is defined in both rules/b.yaml and rules/a.yaml."
}

@test "without a root .semgrepignore the summary says the built-in ignore list applied and names the override" {
  scan
  assert_success
  assert_output_contains "::notice title=Security::Opengrep's built-in ignore list applied" "Add a root .semgrepignore, even an empty one, to replace the list."
  assert_equal "$(jq -r '.notes[0]' "$(osw_output_get "$BATS_TEST_TMPDIR/out" document)" | grep -c 'built-in ignore list')" 1
  assert_equal "$(jq -r '.notes[1]' "$(osw_output_get "$BATS_TEST_TMPDIR/out" document)")" "1 finding(s) were suppressed inline with nosemgrep comments."
}

@test "with a root .semgrepignore there is no note, and only local rules and anchored excludes reach Opengrep" {
  : >"$repo/.semgrepignore"
  scan OSW_EXCLUDE_PATHS=$'tests/fixtures\n.oss-security-workflows'
  assert_success
  refute_output_contains "built-in ignore list"
  assert_file_contains "$STUB_LOG" "--config $OSW_ACTIONS/opengrep/rules" "--exclude=/tests/fixtures --exclude=/.oss-security-workflows --no-rewrite-rule-ids"
  refute_file_contains "$STUB_LOG" "--disable-version-check" "--config p/" "--config auto"
}

@test "a sast-rules entry that does not exist fails naming it" {
  scan OSW_SAST_RULES=missing/rules
  assert_failure
  assert_output_contains "sast-rules names missing/rules, which does not exist in the repository."
}
