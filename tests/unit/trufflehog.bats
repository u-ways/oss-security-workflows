#!/usr/bin/env bats
# Tests for .github/actions/trufflehog: the source arguments for every range,
# the allow-list projection, fingerprints, the log guard and the scan exit
# codes, over the stored TruffleHog output (fake oswsample_ values only).

load helpers

setup() {
  dir="$BATS_TEST_TMPDIR/out"
  mkdir -p "$dir"
  verified_value=$(jq -r '.Raw' "$OSW_SAMPLES/trufflehog/verified.native.jsonl")
  unknown_value=$(jq -r '.Raw' "$OSW_SAMPLES/trufflehog/unknown.native.jsonl" | head -n1)
}

# redact <raw jsonl> [log text]: run redact.sh on a copy (it deletes its input).
redact() {
  cp "$1" "$BATS_TEST_TMPDIR/raw.jsonl"
  printf '%s\n' "${2:-trufflehog finished scanning}" >"$BATS_TEST_TMPDIR/trufflehog.log"
  osw_run "$OSW_ACTIONS/trufflehog/redact.sh" "$BATS_TEST_TMPDIR/raw.jsonl" "$BATS_TEST_TMPDIR/trufflehog.log" "$dir" tests/fixtures/trufflehog/planted 3.100.1
}

finalise() { # finalise <document> <fail-on> [active json]
  jq -L "$OSW_LIB" --arg fail "$2" --argjson active "${3:-[]}" \
    'include "findings"; finalise([".oss-security-workflows"]; $active; "trufflehog-fail-on"; $fail; "2026-12-01")' "$1"
}

@test "the stored samples hold no value the fixture detector matches" {
  run grep -rEl 'oswfixture_[0-9a-f]{32}' "$OSW_SAMPLES"
  assert_equal "$output" ""
  [[ $verified_value == oswsample_* && $unknown_value == oswsample_* ]] || fail "the samples must use oswsample_ values"
}

@test "the planted fixture token exists in exactly one file" {
  run grep -rlE 'oswfixture_[0-9a-f]{32}' "$OSW_REPO_ROOT/tests" "$OSW_REPO_ROOT/docs" "$OSW_REPO_ROOT/.github" "$OSW_REPO_ROOT/README.md"
  assert_equal "$output" "$OSW_REPO_ROOT/tests/fixtures/trufflehog/planted/settings.env"
}

@test "a verified custom detector match normalises to the golden document, with no raw value anywhere" {
  redact "$OSW_SAMPLES/trufflehog/verified.native.jsonl"
  assert_success
  finalise "$dir/document.json" HIGH >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/trufflehog/verified.golden.json"
  jq -L "$OSW_LIB" 'include "sarif"; to_sarif' "$BATS_TEST_TMPDIR/doc.json" >"$BATS_TEST_TMPDIR/doc.sarif"
  osw_golden "$BATS_TEST_TMPDIR/doc.sarif" "$OSW_SAMPLES/trufflehog/verified.golden.sarif"
  assert_equal "$(jq -c '.findings[0] | [.rule, .title, .severity, .location]' "$BATS_TEST_TMPDIR/doc.json")" \
    '["OswFixtureToken","OswFixtureToken secret, verified","CRITICAL",{"path":"tests/fixtures/trufflehog/planted/settings.env","line":4}]'
  for file in "$BATS_TEST_TMPDIR/doc.json" "$BATS_TEST_TMPDIR/doc.sarif" "$dir/document.json"; do
    refute_file_contains "$file" "$verified_value" '"response"' "SecretParts"
  done
  refute_output_contains "$verified_value"
  [[ ! -e $BATS_TEST_TMPDIR/raw.jsonl && ! -e $dir/guard.patterns ]] || fail "the raw output or the pattern file was left behind"
}

@test "unknown results from the history name their commit in the notes and share one fingerprint across files" {
  redact "$OSW_SAMPLES/trufflehog/unknown.native.jsonl"
  assert_success
  finalise "$dir/document.json" HIGH >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/trufflehog/unknown.golden.json"
  assert_equal "$(jq -c '[.findings[].id] | unique | length' "$BATS_TEST_TMPDIR/doc.json")" 1
  assert_equal "$(jq -c '[.findings[] | [.severity, .title, .location.path]]' "$BATS_TEST_TMPDIR/doc.json")" \
    '[["HIGH","OswFixtureToken secret, unknown","app/secret.env"],["HIGH","OswFixtureToken secret, unknown","tests/fixtures/secret.env"]]'
  assert_file_contains "$BATS_TEST_TMPDIR/doc.json" "was added in commit ae641368181cb415b6fb5d87c5d97abec9a2a747."
  refute_file_contains "$BATS_TEST_TMPDIR/doc.json" "$unknown_value" "fixture@example.com"
}

@test "the fingerprint is TH- and the first 16 hex of sha256(DetectorName, newline, raw), whatever the detector is named" {
  redact "$OSW_SAMPLES/trufflehog/verified.native.jsonl"
  expected="TH-$(printf 'CustomRegex\n%s' "$verified_value" | sha256sum | cut -c1-16)"
  assert_equal "$(jq -r '.findings[0].id' "$dir/document.json")" "$expected"
  jq -c '.ExtraData.name = "RenamedDetector"' "$OSW_SAMPLES/trufflehog/verified.native.jsonl" >"$BATS_TEST_TMPDIR/renamed.jsonl"
  redact "$BATS_TEST_TMPDIR/renamed.jsonl"
  assert_equal "$(jq -r '.findings[0] | [.id, .rule] | join(" ")' "$dir/document.json")" "$expected RenamedDetector"
}

@test "a built-in detector keeps its name, RawV2 wins over Raw, and fields added upstream are dropped" {
  jq -c '.DetectorName = "AWS" | .ExtraData = {account: "oswsample-account"} | .RawV2 = "oswsample_raw_v2_value" | .NewSecretField = "oswsample_new"' \
    "$OSW_SAMPLES/trufflehog/verified.native.jsonl" >"$BATS_TEST_TMPDIR/aws.jsonl"
  redact "$BATS_TEST_TMPDIR/aws.jsonl"
  assert_equal "$(jq -r '.findings[0] | [.id, .rule, .title] | join("|")' "$dir/document.json")" \
    "TH-$(printf 'AWS\n%s' oswsample_raw_v2_value | sha256sum | cut -c1-16)|AWS|AWS secret, verified"
  refute_file_contains "$dir/document.json" oswsample_new oswsample-account oswsample_raw_v2_value
}

@test "an empty RawV2 and a multi-line key do not trip the guard on a clean log, which is shown" {
  jq -c '.DetectorName = "PrivateKey" | .Raw = "-----BEGIN OSW SAMPLE KEY-----\noswsampleKEYline1abc\n\noswsampleKEYline2def\n-----END OSW SAMPLE KEY-----\n" | .RawV2 = ""' \
    "$OSW_SAMPLES/trufflehog/verified.native.jsonl" >"$BATS_TEST_TMPDIR/pem.jsonl"
  redact "$BATS_TEST_TMPDIR/pem.jsonl" "finished scanning: 1 chunk, no errors"
  assert_success
  assert_output_contains "::group::TruffleHog log" "finished scanning: 1 chunk, no errors"
  [[ $output =~ ::stop-commands::(osw-[0-9a-f]{32})$'\n'"finished scanning: 1 chunk, no errors"$'\n'::(osw-[0-9a-f]{32}):: && ${BASH_REMATCH[1]} == "${BASH_REMATCH[2]}" ]] ||
    fail "the log is not printed with workflow commands paused: $output"
  refute_file_contains "$dir/document.json" oswsampleKEYline1abc
}

@test "a planted value in the log withholds the log and fails the step" {
  redact "$OSW_SAMPLES/trufflehog/verified.native.jsonl" "debug: matched $verified_value in settings.env"
  assert_failure
  assert_output_contains "TruffleHog log may contain a secret; log withheld."
  refute_output_contains "$verified_value"
  [[ ! -e $BATS_TEST_TMPDIR/trufflehog.log && ! -e $BATS_TEST_TMPDIR/raw.jsonl ]] || fail "the log or the raw output was left behind"
}

@test "a line of a multi-line value in the log trips the guard" {
  jq -c '.Raw = "-----BEGIN OSW SAMPLE KEY-----\noswsampleKEYline1abc\n-----END OSW SAMPLE KEY-----"' \
    "$OSW_SAMPLES/trufflehog/verified.native.jsonl" >"$BATS_TEST_TMPDIR/pem.jsonl"
  redact "$BATS_TEST_TMPDIR/pem.jsonl" "context: oswsampleKEYline1abc"
  assert_failure
  assert_output_contains "log withheld"
}

@test "verified findings breach the default gate, unknown ones only a HIGH gate, and a fingerprint exclusion holds" {
  redact "$OSW_SAMPLES/trufflehog/unknown.native.jsonl"
  assert_equal "$(finalise "$dir/document.json" CRITICAL | jq -c '[.gate.breached, .counts.high]')" '[false,2]'
  assert_equal "$(finalise "$dir/document.json" HIGH | jq -c '.gate.breached')" true
  id=$(jq -r '.findings[0].id' "$dir/document.json")
  assert_equal "$(finalise "$dir/document.json" HIGH "[{\"id\": \"$id\", \"until\": \"2026-12-31\", \"reason\": \"\"}]" | jq -c '[.gate.breached, .counts.excluded]')" '[false,2]'
}

# range [NAME=value...]: run range.sh in a scratch repository.
range() {
  osw_run GIT_CONFIG_GLOBAL="$GIT_CONFIG_GLOBAL" GITHUB_STEP_SUMMARY="$BATS_TEST_TMPDIR/summary" "$@" \
    bash -c 'cd "$0" && "$1" "$2" && cat "$2/source.args"' "$repo" "$OSW_ACTIONS/trufflehog/range.sh" "$BATS_TEST_TMPDIR/range"
}

scratch_repo() {
  export GIT_CONFIG_GLOBAL="$BATS_TEST_TMPDIR/gitconfig"
  git config --global user.email fixture@example.test
  git config --global user.name fixture
  git config --global commit.gpgsign false
  git config --global init.defaultBranch main
  repo="$BATS_TEST_TMPDIR/repo"
  git init -q "$repo"
  printf 'a\n' >"$repo/a.txt" && git -C "$repo" add -A && git -C "$repo" commit -qm root
  root=$(git -C "$repo" rev-parse HEAD)
  printf 'b\n' >"$repo/b.txt" && git -C "$repo" add -A && git -C "$repo" commit -qm second
  head=$(git -C "$repo" rev-parse HEAD)
  event="$BATS_TEST_TMPDIR/event.json"
}

@test "range: a pull request scans base to head with full hashes, and the path filters are anchored and escaped" {
  scratch_repo
  printf '{"pull_request": {"number": 1, "base": {"sha": "%s"}, "head": {"sha": "%s"}}}\n' "$root" "$head" >"$event"
  range OSW_EVENT_NAME=pull_request OSW_EVENT_PATH="$event" OSW_EXCLUDE_PATHS=$'tests/fixtures\n.oss-security-workflows'
  assert_success
  assert_equal "$(paste -sd' ' <<<"$output")" "git file://$repo --since-commit $root --branch $head --exclude-paths $BATS_TEST_TMPDIR/range/exclude-paths.txt"
  assert_equal "$(cat "$BATS_TEST_TMPDIR/range/exclude-paths.txt")" $'^\\.git(/|$)\n^tests/fixtures(/|$)\n^\\.oss-security-workflows(/|$)'
}

@test "range: a working directory other than . becomes an include-paths file for git sources" {
  scratch_repo
  range OSW_HISTORY=full OSW_WORKING_DIRECTORY=services/api.v2
  assert_equal "$(paste -sd' ' <<<"$output")" "git file://$repo --include-paths $BATS_TEST_TMPDIR/range/include-paths.txt --branch $head --exclude-paths $BATS_TEST_TMPDIR/range/exclude-paths.txt"
  assert_equal "$(cat "$BATS_TEST_TMPDIR/range/include-paths.txt")" '^services/api\.v2/'
}

@test "range: a new branch scans the head only from its parent, and a root commit its whole history with a note" {
  scratch_repo
  printf '{"before": "%s", "after": "%s"}\n' 0000000000000000000000000000000000000000 "$head" >"$event"
  range OSW_EVENT_NAME=push OSW_EVENT_PATH="$event"
  assert_output_contains "--since-commit"$'\n'"$root"$'\n'"--branch"$'\n'"$head"
  printf '{"before": "%s", "after": "%s"}\n' 0000000000000000000000000000000000000000 "$root" >"$event"
  range OSW_EVENT_NAME=push OSW_EVENT_PATH="$event"
  refute_output_contains "--since-commit"
  assert_file_contains "$BATS_TEST_TMPDIR/summary" "TruffleHog scanned the whole history of the pushed root commit ${root:0:7}."
}

@test "range: none and other events scan the working tree of the working directory" {
  scratch_repo
  range OSW_HISTORY=none OSW_WORKING_DIRECTORY=app
  assert_equal "$(head -n2 <<<"$output" | paste -sd' ' -)" "filesystem app"
  range OSW_EVENT_NAME=schedule
  assert_equal "$(head -n2 <<<"$output" | paste -sd' ' -)" "filesystem ."
}

# scan [NAME=value...]: trufflehog.sh with a stub that records its arguments,
# prints STUB_RAW to stdout and exits STUB_EXIT.
scan() {
  osw_use_stubs trufflehog
  osw_stub_handler trufflehog <<'HANDLER'
if [[ $1 == --version ]]; then echo "trufflehog 3.100.1"; exit 0; fi
[[ -z ${STUB_RAW:-} ]] || cat "$STUB_RAW"
echo '{"level":"info-0","msg":"finished scanning"}' >&2
exit "${STUB_EXIT:-0}"
HANDLER
  osw_run RUNNER_TEMP="$BATS_TEST_TMPDIR/runner" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/output" GITHUB_STEP_SUMMARY="$BATS_TEST_TMPDIR/summary" \
    PATH="$PATH" STUB_LOG="$STUB_LOG" STUB_TRUFFLEHOG_HANDLER="$STUB_TRUFFLEHOG_HANDLER" OSW_HISTORY=none "$@" \
    bash -c 'cd "$0" && exec "$1" scan' "$OSW_REPO_ROOT" "$OSW_ACTIONS/trufflehog/trufflehog.sh"
}

@test "the scan passes the results, the custom detectors and no --fail, and keeps the raw output out of the workspace" {
  scan STUB_RAW="$OSW_SAMPLES/trufflehog/verified.native.jsonl" OSW_RESULTS=verified,unknown OSW_CONFIG=tests/fixtures/trufflehog/detectors.yaml OSW_WORKING_DIRECTORY=tests/fixtures/trufflehog/planted
  assert_success
  assert_file_contains "$STUB_LOG" "trufflehog filesystem tests/fixtures/trufflehog/planted --exclude-paths" "--config tests/fixtures/trufflehog/detectors.yaml --results=verified,unknown --json --no-update --fail-on-scan-errors --log-level=0"
  refute_file_contains "$STUB_LOG" "--fail "
  [[ ! -e $BATS_TEST_TMPDIR/runner/osw/trufflehog/raw.jsonl ]] || fail "the raw output was left behind"
  assert_equal "$(jq -r '.findings[0].rule' "$(osw_output_get "$BATS_TEST_TMPDIR/output" document)")" OswFixtureToken
  run find "$BATS_TEST_TMPDIR/runner" -name '*.native.json'
  assert_equal "$output" ""
}

@test "a missing trufflehog-config fails before scanning, naming the input and the path" {
  scan OSW_CONFIG=.github/trufflehog.yaml
  assert_failure
  assert_output_contains "::error title=Security: trufflehog-config::trufflehog-config names .github/trufflehog.yaml, which does not exist in the repository."
  refute_file_contains "$STUB_LOG" "trufflehog filesystem"
}

@test "a non-zero exit is a scanner error, and the raw output is still deleted" {
  scan STUB_RAW="$OSW_SAMPLES/trufflehog/verified.native.jsonl" STUB_EXIT=1
  assert_failure
  assert_output_contains "TruffleHog failed with exit code 1. This is a scanner error, not a finding."
  [[ ! -e $BATS_TEST_TMPDIR/runner/osw/trufflehog/raw.jsonl ]] || fail "the raw output was left behind"
}
