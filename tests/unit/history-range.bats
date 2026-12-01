#!/usr/bin/env bats
# Tests for .github/actions/lib/history-range.sh, the commit range that gitleaks
# and TruffleHog share, on temporary repositories: full hashes, parents from git
# rev-parse, a root commit, a missing before and a fetched pull request head.

load helpers

setup() {
  export GIT_CONFIG_GLOBAL="$BATS_TEST_TMPDIR/gitconfig"
  git config --global user.email fixture@example.test
  git config --global user.name fixture
  git config --global commit.gpgsign false
  git config --global init.defaultBranch main
  origin="$BATS_TEST_TMPDIR/origin"
  git init -q "$origin"
  commit() { printf '%s\n' "$2" >"$1/$2.txt" && git -C "$1" add -A && git -C "$1" commit -qm "$2" && git -C "$1" rev-parse HEAD; }
  root=$(commit "$origin" root)
  second=$(commit "$origin" second)
  event="$BATS_TEST_TMPDIR/event.json"
  summary="$BATS_TEST_TMPDIR/summary"
  : >"$summary"
}

# range <dir> <history> <event name>: print mode, base and head.
range() {
  osw_run GIT_CONFIG_GLOBAL="$GIT_CONFIG_GLOBAL" GITHUB_STEP_SUMMARY="$summary" PATH="$PATH" bash -c '
    cd "$1" && source "$2/common.sh" && source "$2/history-range.sh"
    osw_history_range "$3" "$4" "$5" main tool
    printf "%s %s %s\n" "$OSW_RANGE_MODE" "${OSW_RANGE_BASE:--}" "${OSW_RANGE_HEAD:--}"' _ "$1" "$OSW_LIB" "$2" "$3" "$event"
}

@test "a pull request range is base to head, as full hashes" {
  printf '{"pull_request": {"number": 1, "base": {"sha": "%s"}, "head": {"sha": "%s"}}}\n' "$root" "$second" >"$event"
  range "$origin" changes pull_request
  assert_success
  assert_equal "$output" "range $root $second"
}

@test "a fork's missing head on pull_request_target is fetched into a private ref without a checkout" {
  git -C "$origin" checkout -q -b fork
  head=$(commit "$origin" fork-change)
  git -C "$origin" update-ref "refs/pull/7/head" "$head"
  git -C "$origin" checkout -q main
  git -C "$origin" branch -q -D fork
  git clone -q --no-local "$origin" "$BATS_TEST_TMPDIR/clone"
  git -C "$BATS_TEST_TMPDIR/clone" cat-file -e "$head^{commit}" 2>/dev/null && fail "the clone already holds the fork's head"
  before=$(git -C "$BATS_TEST_TMPDIR/clone" rev-parse HEAD)
  printf '{"pull_request": {"number": 7, "base": {"sha": "%s"}, "head": {"sha": "%s"}}}\n' "$second" "$head" >"$event"
  range "$BATS_TEST_TMPDIR/clone" changes pull_request_target
  assert_success
  assert_equal "$output" "range $second $head"
  assert_equal "$(git -C "$BATS_TEST_TMPDIR/clone" rev-parse refs/osw/pull/7/head)" "$head"
  assert_equal "$(git -C "$BATS_TEST_TMPDIR/clone" rev-parse HEAD)" "$before"
  assert_equal "$(git -C "$BATS_TEST_TMPDIR/clone" status --porcelain)" ""
}

@test "a head that cannot be fetched falls back to the whole history with a notice" {
  git clone -q --no-local "$origin" "$BATS_TEST_TMPDIR/clone"
  printf '{"pull_request": {"number": 9, "base": {"sha": "%s"}, "head": {"sha": "%s"}}}\n' "$root" 1111111111111111111111111111111111111111 >"$event"
  range "$BATS_TEST_TMPDIR/clone" changes pull_request_target
  assert_success
  assert_output_contains "::notice title=Security::The pull request head 1111111 could not be fetched, so tool scanned the whole history" "full - -"
}

@test "a push that creates a branch scans the head commit only, with its parent from git rev-parse" {
  printf '{"before": "%s", "after": "%s"}\n' 0000000000000000000000000000000000000000 "$second" >"$event"
  range "$origin" changes push
  assert_equal "$output" "head $root $second"
  assert_file_contains "$summary" "tool scanned the pushed head commit only, because the push created the branch."
}

@test "a pushed root commit has no parent" {
  printf '{"before": "%s", "after": "%s"}\n' 0000000000000000000000000000000000000000 "$root" >"$event"
  range "$origin" changes push
  assert_equal "$output" "head - $root"
}

@test "a push whose before was force-pushed away scans from the merge base with the default branch" {
  git -C "$origin" checkout -q -b topic
  topic=$(commit "$origin" topic)
  printf '{"before": "%s", "after": "%s"}\n' 2222222222222222222222222222222222222222 "$topic" >"$event"
  range "$origin" changes push
  assert_output_contains "::notice title=Security::The push's previous commit 2222222 is not in the history (it was force-pushed away), so tool scanned $second..$topic." "range $second $topic"
}

@test "a push range is before to after; full and none need no event; other events read no commits" {
  printf '{"before": "%s", "after": "%s"}\n' "$root" "$second" >"$event"
  range "$origin" changes push
  assert_equal "$output" "range $root $second"
  range "$origin" full pull_request
  assert_equal "$output" "full - -"
  range "$origin" none push
  assert_equal "$output" "none - -"
  range "$origin" changes schedule
  assert_equal "$output" "none - -"
}

@test "gitleaks turns the shared range into its log options" {
  printf '{"before": "%s", "after": "%s"}\n' 0000000000000000000000000000000000000000 "$second" >"$event"
  osw_run GIT_CONFIG_GLOBAL="$GIT_CONFIG_GLOBAL" OSW_EVENT_NAME=push OSW_EVENT_PATH="$event" OSW_WORKING_DIRECTORY=app PATH="$PATH" \
    bash -c 'cd "$0" && exec "$1" range' "$origin" "$OSW_ACTIONS/gitleaks/gitleaks.sh"
  assert_equal "${lines[-1]}" "-1 $second -- app"
  printf '{"pull_request": {"number": 1, "base": {"sha": "%s"}, "head": {"sha": "%s"}}}\n' "$root" "$second" >"$event"
  osw_run GIT_CONFIG_GLOBAL="$GIT_CONFIG_GLOBAL" OSW_EVENT_NAME=pull_request OSW_EVENT_PATH="$event" PATH="$PATH" \
    bash -c 'cd "$0" && exec "$1" range' "$origin" "$OSW_ACTIONS/gitleaks/gitleaks.sh"
  assert_equal "$output" "$root..$second"
}
