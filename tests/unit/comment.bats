#!/usr/bin/env bats
# Tests for report-findings/comment.sh (sticky comments, stubbed gh) and the
# publish step of report-findings.sh.

load helpers

setup() {
  osw_use_stubs gh
  comment="$OSW_ACTIONS/report-findings/comment.sh"
  rf="$OSW_ACTIONS/report-findings/report-findings.sh"
  export RUNNER_TEMP="$BATS_TEST_TMPDIR/runner"
  mkdir -p "$RUNNER_TEMP"
}

# gh_comments <page files...>: a stub that serves comment pages to --paginate
# (applying the --jq filter to each page, as gh does) and records writes.
gh_comments() {
  printf '%s\n' "$@" >"$BATS_TEST_TMPDIR/pages"
  osw_stub_handler gh <<HANDLER
args=("\$@")
if [[ " \$* " == *" --paginate "* ]]; then
  filter=""
  for ((i = 0; i < \${#args[@]}; i++)); do [[ \${args[i]} == --jq ]] && filter=\${args[i+1]}; done
  while IFS= read -r page; do jq -r "\$filter" "\$page"; done <"$BATS_TEST_TMPDIR/pages"
  exit 0
fi
for ((i = 0; i < \${#args[@]}; i++)); do [[ \${args[i]} == --input ]] && cp "\${args[i+1]}" "$BATS_TEST_TMPDIR/payload.json"; done
exit \${STUB_GH_WRITE_STATUS:-0}
HANDLER
}

run_comment() { # run_comment <marker> <active> [NAME=value...]
  local marker=$1 active=$2
  shift 2
  osw_run GITHUB_REPOSITORY=u-ways/example PATH="$PATH" "$@" "$comment" 7 "$marker" "body text" "$active" tool
}

@test "comments are listed 100 per page across pages and the bot comment with the marker is updated" {
  gh_comments "$OSW_SAMPLES/comment/page-1.json" "$OSW_SAMPLES/comment/page-2.json"
  run_comment "<!-- oss-security-workflows:opengrep -->" 2
  assert_success
  assert_file_contains "$STUB_LOG" "gh api --paginate repos/u-ways/example/issues/7/comments?per_page=100" "gh api -X PATCH repos/u-ways/example/issues/comments/201"
  refute_file_contains "$STUB_LOG" "comments/101" "-X POST"
  assert_equal "$(jq -r .body "$BATS_TEST_TMPDIR/payload.json")" "body text"
}

@test "a comment by a person that quotes the marker is never touched" {
  gh_comments "$OSW_SAMPLES/comment/page-1.json"
  run_comment "<!-- oss-security-workflows:opengrep -->" 1
  assert_file_contains "$STUB_LOG" "gh api -X POST repos/u-ways/example/issues/7/comments"
  refute_file_contains "$STUB_LOG" "comments/101"
}

@test "a clean scan creates no comment" {
  gh_comments "$OSW_SAMPLES/comment/page-1.json"
  run_comment "<!-- oss-security-workflows:hadolint -->" 0
  assert_success
  assert_output_contains "no comment posted"
  refute_file_contains "$STUB_LOG" "-X POST" "-X PATCH"
}

@test "an existing comment is updated when the latest run found none" {
  gh_comments "$OSW_SAMPLES/comment/page-1.json"
  run_comment "<!-- oss-security-workflows:grype -->" 0
  assert_file_contains "$STUB_LOG" "gh api -X PATCH repos/u-ways/example/issues/comments/102"
}

@test "a 403 answer, as for a fork, warns and exits successfully" {
  gh_comments "$OSW_SAMPLES/comment/page-1.json"
  osw_stub_handler gh <<'HANDLER'
echo "gh: Resource not accessible by integration (HTTP 403)" >&2
exit 1
HANDLER
  run_comment "<!-- oss-security-workflows:grype -->" 3
  assert_success
  assert_output_contains "::warning title=Security::Could not post the tool comment (403)"
}

@test "publish with a failed Code Scanning upload writes one warning naming the category and leaves the gate passed" {
  out="$BATS_TEST_TMPDIR/output"
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$out" OSW_TODAY=2027-01-30 OSW_TOOL=checkov OSW_SCAN=iac OSW_SLUG=infra \
    OSW_DOCUMENT="$OSW_SAMPLES/report-findings/grype.pre.json" OSW_SARIF_MODE=derived OSW_FAIL_ON=CRITICAL OSW_EXCLUSIONS="CVE-2020-1747,2027-02-01" \
    "$rf" prepare
  assert_success
  summary="$BATS_TEST_TMPDIR/summary.md"
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_STEP_SUMMARY="$summary" OSW_TOOL=checkov OSW_SCAN=iac OSW_SLUG=infra \
    OSW_UPLOAD_SARIF=true OSW_CODE_SCANNING_OUTCOME=failure GITHUB_EVENT_NAME=push "$rf" publish
  assert_success
  [[ $(grep -c '^::warning' <<<"$output") -eq 1 ]]
  assert_output_contains "::warning title=Security::The Code Scanning upload of the SARIF category checkov-infra failed"
  assert_equal "$(jq -c '[.breached, .input, .fail_on]' "$RUNNER_TEMP/osw/gates/checkov.json")" '[false,"iac-fail-on","CRITICAL"]'
  assert_file_contains "$summary" "### IaC: "
}

@test "the summary is written even when the gate is breached, showing the blocking findings" {
  out="$BATS_TEST_TMPDIR/output"
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$out" OSW_TODAY=2027-01-30 OSW_TOOL=grype OSW_SCAN=sca \
    OSW_DOCUMENT="$OSW_SAMPLES/report-findings/grype.pre.json" OSW_SARIF_MODE=derived OSW_FAIL_ON="HIGH|fixed" "$rf" prepare
  summary="$BATS_TEST_TMPDIR/summary.md"
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_STEP_SUMMARY="$summary" OSW_TOOL=grype OSW_SCAN=sca GITHUB_EVENT_NAME=push "$rf" publish
  assert_success
  assert_file_contains "$summary" "> [!CAUTION]" "CVE-2020-1747" "**blocking**"
  assert_equal "$(jq -c '.breached' "$RUNNER_TEMP/osw/gates/grype.json")" true
}

@test "publish posts the comment on pull requests only" {
  gh_comments "$OSW_SAMPLES/comment/page-1.json"
  printf '{"pull_request": {"number": 7, "head": {"sha": "0123456789abcdef0123456789abcdef01234567"}}}\n' >"$BATS_TEST_TMPDIR/event.json"
  out="$BATS_TEST_TMPDIR/output"
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$out" OSW_TODAY=2027-01-30 OSW_TOOL=grype OSW_SCAN=sca \
    OSW_DOCUMENT="$OSW_SAMPLES/report-findings/grype.pre.json" OSW_SARIF_MODE=none "$rf" prepare
  osw_run RUNNER_TEMP="$RUNNER_TEMP" OSW_TOOL=grype OSW_SCAN=sca GITHUB_EVENT_NAME=pull_request GITHUB_EVENT_PATH="$BATS_TEST_TMPDIR/event.json" \
    GITHUB_REPOSITORY=u-ways/example PATH="$PATH" "$rf" publish
  assert_success
  assert_file_contains "$STUB_LOG" "gh api -X PATCH repos/u-ways/example/issues/comments/102"
  assert_equal "$(jq -r '.body | split("\n")[0]' "$BATS_TEST_TMPDIR/payload.json")" "<!-- oss-security-workflows:grype -->"
  assert_file_contains "$BATS_TEST_TMPDIR/payload.json" "blob/0123456789abcdef0123456789abcdef01234567/"
  : >"$STUB_LOG"
  osw_run RUNNER_TEMP="$RUNNER_TEMP" OSW_TOOL=grype OSW_SCAN=sca OSW_POST_PR_COMMENT=false GITHUB_EVENT_NAME=pull_request \
    GITHUB_EVENT_PATH="$BATS_TEST_TMPDIR/event.json" GITHUB_REPOSITORY=u-ways/example PATH="$PATH" "$rf" publish
  refute_file_contains "$STUB_LOG" "comments"
}
