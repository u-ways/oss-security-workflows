#!/usr/bin/env bats
# Tests for .github/actions/gitleaks: the history range for each event, the
# missing-head fetch and missing-before fallbacks, and the merge of the tree and
# history reports.

load helpers

setup() {
  export GIT_CONFIG_GLOBAL="$BATS_TEST_TMPDIR/gitconfig"
  git config --global user.email fixture@example.test
  git config --global user.name fixture
  git config --global commit.gpgsign false
  git config --global init.defaultBranch main
  repo="$BATS_TEST_TMPDIR/repo"
  git init -q "$repo"
  commit() { # commit <file> <content>: prints the new commit
    mkdir -p "$repo/$(dirname "$1")"
    printf '%s\n' "$2" >"$repo/$1"
    git -C "$repo" add -A && git -C "$repo" commit -qm "change $1" && git -C "$repo" rev-parse HEAD
  }
  base=$(commit README.md base)
  head=$(commit app/settings.py change)
}

event() { printf '%s\n' "$1" >"$BATS_TEST_TMPDIR/event.json"; }

range() { # range <event name> [NAME=value...]
  local name=$1
  shift
  osw_run GIT_CONFIG_GLOBAL="$GIT_CONFIG_GLOBAL" OSW_EVENT_NAME="$name" OSW_EVENT_PATH="$BATS_TEST_TMPDIR/event.json" "$@" \
    bash -c 'cd "$0" && exec "$@"' "$repo" "$OSW_ACTIONS/gitleaks/gitleaks.sh" range
}

last_line() { tail -n1 <<<"$output"; }

@test "a pull request scans base..head" {
  event "{\"pull_request\": {\"number\": 7, \"base\": {\"sha\": \"$base\"}, \"head\": {\"sha\": \"$head\"}}}"
  range pull_request
  assert_success
  assert_equal "$(last_line)" "$base..$head"
}

@test "the range is limited to the working directory" {
  event "{\"pull_request\": {\"number\": 7, \"base\": {\"sha\": \"$base\"}, \"head\": {\"sha\": \"$head\"}}}"
  range pull_request OSW_WORKING_DIRECTORY=app
  assert_equal "$(last_line)" "$base..$head -- app"
}

@test "pull_request_target from a fork: the missing head is fetched from pull/<number>/head without checkout" {
  remote="$BATS_TEST_TMPDIR/remote.git"
  git clone -q --bare "$repo" "$remote"
  side=$(git -C "$repo" commit -q --allow-empty -m "fork commit" && git -C "$repo" rev-parse HEAD)
  git -C "$repo" push -q "$remote" "$side:refs/pull/7/head"
  rm -rf "$repo"
  git clone -q "file://$remote" "$repo"
  git -C "$repo" cat-file -e "$side^{commit}" 2>/dev/null && fail "the fork commit should be missing from the clone"
  before_head=$(git -C "$repo" rev-parse HEAD)
  event "{\"pull_request\": {\"number\": 7, \"base\": {\"sha\": \"$base\"}, \"head\": {\"sha\": \"$side\"}}}"
  range pull_request_target
  assert_success
  assert_equal "$(last_line)" "$base..$side"
  assert_equal "$(git -C "$repo" rev-parse HEAD)" "$before_head"
}

@test "pull_request_target whose head cannot be fetched scans the whole history with a notice" {
  remote="$BATS_TEST_TMPDIR/remote.git"
  git clone -q --bare "$repo" "$remote"
  rm -rf "$repo"
  git clone -q "file://$remote" "$repo"
  event "{\"pull_request\": {\"number\": 9, \"base\": {\"sha\": \"$base\"}, \"head\": {\"sha\": \"$(printf 'f%.0s' {1..40})\"}}}"
  range pull_request_target
  assert_success
  assert_output_contains "::notice title=Security::The pull request head ffffff" "could not be fetched, so gitleaks scanned the whole history"
  assert_equal "$(last_line)" full
}

@test "a push scans before..after" {
  event "{\"before\": \"$base\", \"after\": \"$head\"}"
  range push
  assert_equal "$(last_line)" "$base..$head"
}

@test "a push that creates a branch scans the pushed head only and says so" {
  event "{\"before\": \"0000000000000000000000000000000000000000\", \"after\": \"$head\"}"
  range push GITHUB_STEP_SUMMARY="$BATS_TEST_TMPDIR/summary"
  assert_equal "$(last_line)" "-1 $head"
  assert_file_contains "$BATS_TEST_TMPDIR/summary" "scanned the pushed head commit only, because the push created the branch"
}

@test "a push whose before commit was force-pushed away scans from the merge base and names the range" {
  git -C "$repo" branch -q feature
  feature=$(git -C "$repo" checkout -q feature && printf 'x\n' >"$repo/x" && git -C "$repo" add x && git -C "$repo" commit -qm x && git -C "$repo" rev-parse HEAD)
  git -C "$repo" checkout -q main
  event "{\"before\": \"$(printf 'a%.0s' {1..40})\", \"after\": \"$feature\"}"
  range push OSW_DEFAULT_BRANCH=main
  assert_success
  assert_output_contains "::notice title=Security::The push's previous commit aaaaaaa is not in the history (it was force-pushed away), so gitleaks scanned $head..$feature."
  assert_equal "$(last_line)" "$head..$feature"
}

@test "full and none, and other events under changes" {
  range pull_request OSW_HISTORY=full
  assert_equal "$(last_line)" full
  range pull_request OSW_HISTORY=none
  assert_equal "$(last_line)" none
  range schedule
  assert_equal "$(last_line)" none
}

@test "tree and history findings of the same file, line and rule merge into the history finding" {
  osw_use_stubs gitleaks
  osw_stub_handler gitleaks <<HANDLER
report=""
for ((i = 1; i <= \$#; i++)); do [[ \${!i} == --report-path ]] && { j=\$((i + 1)); report=\${!j}; }; done
case \$1 in
  dir) cp "$OSW_SAMPLES/gitleaks/tree.native.json" "\$report" ;;
  git) cp "$OSW_SAMPLES/gitleaks/history.native.json" "\$report" ;;
  version) echo 8.30.1 ;;
esac
HANDLER
  mkdir -p "$repo/tests/fixtures/secrets/planted"
  event "{\"pull_request\": {\"number\": 7, \"base\": {\"sha\": \"$base\"}, \"head\": {\"sha\": \"$head\"}}}"
  osw_run GIT_CONFIG_GLOBAL="$GIT_CONFIG_GLOBAL" RUNNER_TEMP="$BATS_TEST_TMPDIR/runner" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out" PATH="$PATH" \
    OSW_EVENT_NAME=pull_request OSW_EVENT_PATH="$BATS_TEST_TMPDIR/event.json" OSW_WORKING_DIRECTORY=tests/fixtures/secrets/planted \
    bash -c 'cd "$0" && exec "$@"' "$repo" "$OSW_ACTIONS/gitleaks/gitleaks.sh" scan
  assert_success
  document=$(osw_output_get "$BATS_TEST_TMPDIR/out" document)
  jq -L "$OSW_LIB" 'include "findings"; finalise([".oss-security-workflows"]; []; "secrets-fail-on"; "HIGH"; "2026-12-01")' "$document" >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/gitleaks/merged.golden.json"
  jq -L "$OSW_LIB" 'include "sarif"; to_sarif' "$BATS_TEST_TMPDIR/doc.json" >"$BATS_TEST_TMPDIR/doc.sarif"
  osw_golden "$BATS_TEST_TMPDIR/doc.sarif" "$OSW_SAMPLES/gitleaks/merged.golden.sarif"
  assert_equal "$(jq -c '[(.findings | length), .findings[0].id, .findings[0].aliases, .findings[0].severity]' "$BATS_TEST_TMPDIR/doc.json")" \
    '[1,"6ecc054080342f8e774e2d9fa52638011ad89412:tests/fixtures/secrets/planted/settings.py:generic-api-key:5",["tests/fixtures/secrets/planted/settings.py:generic-api-key:5"],"CRITICAL"]'
  assert_file_contains "$BATS_TEST_TMPDIR/runner/osw/gitleaks/config.toml" "useDefault = true" "'''^\.oss-security-workflows(/|\$)''',"
}

@test "an exclusion in the working-tree form excludes the merged history finding" {
  run jq -L "$OSW_LIB" 'include "findings"; .findings |= map(.excluded = null) | finalise([]; [{"id": "tests/fixtures/secrets/planted/settings.py:generic-api-key:5", "until": "2027-01-01", "reason": ""}]; "secrets-fail-on"; "HIGH"; "2026-12-01")' "$OSW_SAMPLES/gitleaks/merged.golden.json"
  assert_equal "$(jq -c '[.findings[0].excluded.by, .gate.breached]' <<<"$output")" '["exclusion",false]'
}
