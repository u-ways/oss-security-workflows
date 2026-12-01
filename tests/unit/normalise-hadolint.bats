#!/usr/bin/env bats
# Tests for .github/actions/hadolint: level mapping with the DL3002 override,
# Dockerfile discovery and the nothing-found case.

load helpers

setup() {
  export RUNNER_TEMP="$BATS_TEST_TMPDIR/runner"
  repo="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$repo/app"
}

normalise() {
  jq --arg wd . --arg version 2.15.1 --argjson map "$(cat "$OSW_ACTIONS/hadolint/severity-map.json")" -f "$OSW_ACTIONS/hadolint/normalise.jq" "$1"
}

scan() {
  osw_use_stubs hadolint
  osw_stub_handler hadolint <<'HANDLER'
[[ $1 == --version ]] && { echo "Haskell Dockerfile Linter 2.15.1"; exit 0; }
echo '[]'
HANDLER
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out" GITHUB_STEP_SUMMARY="$BATS_TEST_TMPDIR/summary" PATH="$PATH" "$@" \
    bash -c 'cd "$0" && exec "$@"' "$repo" "$OSW_ACTIONS/hadolint/hadolint.sh"
}

@test "the stored planted sample normalises to the golden document and SARIF, with DL3002 raised to HIGH" {
  normalise "$OSW_SAMPLES/hadolint/iac-planted.native.json" >"$BATS_TEST_TMPDIR/pre.json"
  jq -L "$OSW_LIB" 'include "findings"; finalise([".oss-security-workflows"]; []; "iac-fail-on"; "HIGH"; "2026-12-01")' "$BATS_TEST_TMPDIR/pre.json" >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/hadolint/iac-planted.golden.json"
  jq -L "$OSW_LIB" 'include "sarif"; to_sarif' "$BATS_TEST_TMPDIR/doc.json" >"$BATS_TEST_TMPDIR/doc.sarif"
  osw_golden "$BATS_TEST_TMPDIR/doc.sarif" "$OSW_SAMPLES/hadolint/iac-planted.golden.sarif"
  assert_equal "$(jq -c '[.findings[] | [.id, .severity, .location.line]] | sort' "$BATS_TEST_TMPDIR/doc.json")" '[["DL3002","HIGH",4],["DL3007","MEDIUM",2],["DL3066","LOW",4]]'
}

@test "levels map error to HIGH, warning to MEDIUM, info and style to LOW" {
  printf '[{"code":"DL1","level":"error","line":1,"file":"Dockerfile","message":"a"},{"code":"DL2","level":"warning","line":2,"file":"Dockerfile","message":"b"},{"code":"DL3","level":"info","line":3,"file":"Dockerfile","message":"c"},{"code":"SC2086","level":"style","line":4,"file":"Dockerfile","message":"d"}]\n' >"$BATS_TEST_TMPDIR/native.json"
  run normalise "$BATS_TEST_TMPDIR/native.json"
  assert_equal "$(jq -c '[.findings[] | .severity]' <<<"$output")" '["HIGH","MEDIUM","LOW","LOW"]'
  assert_equal "$(jq -r '.findings[3].url' <<<"$output")" "https://www.shellcheck.net/wiki/SC2086"
}

@test "without Dockerfiles the summary says none were found and hadolint does not fail" {
  scan
  assert_success
  assert_file_contains "$BATS_TEST_TMPDIR/summary" "hadolint: no Dockerfiles were found"
  assert_equal "$(jq '.findings | length' "$(osw_output_get "$BATS_TEST_TMPDIR/out" document)")" 0
  refute_file_contains "$STUB_LOG" "--format json"
}

@test "every Dockerfile naming is linted, outside excluded paths" {
  for name in Dockerfile Dockerfile.dev api.Dockerfile Containerfile; do : >"$repo/app/$name"; done
  mkdir -p "$repo/vendored" && : >"$repo/vendored/Dockerfile"
  scan OSW_EXCLUDE_PATHS=$'vendored\n.oss-security-workflows'
  assert_success
  assert_file_contains "$STUB_LOG" "hadolint --config $RUNNER_TEMP/osw/config/hadolint.yaml --no-fail --format json app/Containerfile app/Dockerfile app/Dockerfile.dev app/api.Dockerfile"
  refute_file_contains "$STUB_LOG" "vendored"
}

@test "a .hadolint.yaml in the repository is never loaded and the notes name it" {
  printf 'ignored:\n  - DL3007\n  - DL3002\n' >"$repo/.hadolint.yaml"
  : >"$repo/app/Dockerfile"
  scan
  assert_success
  assert_file_contains "$STUB_LOG" "hadolint --config $RUNNER_TEMP/osw/config/hadolint.yaml --no-fail"
  [[ $RUNNER_TEMP/osw/config/hadolint.yaml != "$repo"/* ]]
  assert_equal "$(cat "$RUNNER_TEMP/osw/config/hadolint.yaml")" "ignored: []"
  assert_output_contains "::notice title=Security::hadolint ignored .hadolint.yaml: configuration files in the scanned repository are never loaded."
  assert_equal "$(jq -r '.notes[0]' "$(osw_output_get "$BATS_TEST_TMPDIR/out" document)")" \
    "hadolint ignored .hadolint.yaml: configuration files in the scanned repository are never loaded. Use inline \`# hadolint ignore=\` comments or iac-exclusions."
}
