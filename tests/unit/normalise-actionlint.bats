#!/usr/bin/env bats
# Tests for .github/actions/actionlint: kind mapping, the explicit file list and
# the nothing-found case.

load helpers

setup() {
  export RUNNER_TEMP="$BATS_TEST_TMPDIR/runner"
  repo="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$repo/svc"
}

normalise() { jq --arg version 1.7.12 --arg root "$2" -f "$OSW_ACTIONS/actionlint/normalise.jq" "$1"; }

scan() {
  osw_use_stubs actionlint
  osw_stub_handler actionlint <<'HANDLER'
[[ $1 == --version ]] && { echo 1.7.12; exit 0; }
echo '[]'
HANDLER
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out" GITHUB_STEP_SUMMARY="$BATS_TEST_TMPDIR/summary" PATH="$PATH" "$@" \
    bash -c 'cd "$0" && exec "$@"' "$repo" "$OSW_ACTIONS/actionlint/actionlint.sh"
}

@test "the stored planted sample normalises to the golden document and SARIF" {
  normalise "$OSW_SAMPLES/actionlint/workflow-lint-planted.native.json" tests/fixtures/workflow-lint/planted >"$BATS_TEST_TMPDIR/pre.json"
  jq -L "$OSW_LIB" 'include "findings"; finalise([".oss-security-workflows"]; []; "workflow-lint-fail-on"; "HIGH"; "2026-12-01")' "$BATS_TEST_TMPDIR/pre.json" >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/actionlint/workflow-lint-planted.golden.json"
  jq -L "$OSW_LIB" 'include "sarif"; to_sarif' "$BATS_TEST_TMPDIR/doc.json" >"$BATS_TEST_TMPDIR/doc.sarif"
  osw_golden "$BATS_TEST_TMPDIR/doc.sarif" "$OSW_SAMPLES/actionlint/workflow-lint-planted.golden.sarif"
  assert_equal "$(jq -c '[.findings[] | [.id, .location.line]]' "$BATS_TEST_TMPDIR/doc.json")" '[["expression",13],["expression",15]]'
}

@test "credentials findings are HIGH, shellcheck and pyflakes LOW, every other kind MEDIUM" {
  printf '[{"kind":"credentials","message":"a","filepath":"w.yml","line":1},{"kind":"shellcheck","message":"b","filepath":"w.yml","line":2},{"kind":"pyflakes","message":"c","filepath":"w.yml","line":3},{"kind":"syntax-check","message":"d","filepath":"w.yml","line":4}]\n' >"$BATS_TEST_TMPDIR/native.json"
  run normalise "$BATS_TEST_TMPDIR/native.json" .
  assert_equal "$(jq -c '[.findings[].severity]' <<<"$output")" '["HIGH","LOW","LOW","MEDIUM"]'
}

@test "only shellcheck findings do not breach the default gate" {
  printf '[{"kind":"shellcheck","message":"SC2086","filepath":"w.yml","line":2}]\n' >"$BATS_TEST_TMPDIR/native.json"
  normalise "$BATS_TEST_TMPDIR/native.json" . >"$BATS_TEST_TMPDIR/pre.json"
  run jq -c -L "$OSW_LIB" 'include "findings"; finalise([]; []; "workflow-lint-fail-on"; "HIGH"; "2026-12-01") | .gate.breached' "$BATS_TEST_TMPDIR/pre.json"
  assert_equal "$output" false
}

@test "every workflow in <root>/.github/workflows/ is passed explicitly" {
  mkdir -p "$repo/svc/.github/workflows"
  : >"$repo/svc/.github/workflows/b.yaml"
  : >"$repo/svc/.github/workflows/a.yml"
  : >"$repo/svc/.github/workflows/notes.txt"
  scan OSW_ROOT=svc
  assert_success
  assert_file_contains "$STUB_LOG" "actionlint -format {{json .}} -no-color svc/.github/workflows/a.yml svc/.github/workflows/b.yaml"
  assert_equal "$(jq -c '.notes' "$(osw_output_get "$BATS_TEST_TMPDIR/out" document)")" '["Checked: svc/.github/workflows/a.yml","Checked: svc/.github/workflows/b.yaml"]'
}

@test "a root without workflows reports that none were found and passes" {
  scan OSW_ROOT=svc
  assert_success
  assert_file_contains "$BATS_TEST_TMPDIR/summary" "actionlint: no workflows were found"
}
