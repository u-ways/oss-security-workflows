#!/usr/bin/env bats
# Tests for the artifact half of report-findings: staging, the per-job name
# registry, and the duplicate check after every upload (stubbed gh).

load helpers

setup() {
  osw_use_stubs gh
  export RUNNER_TEMP="$BATS_TEST_TMPDIR/runner"
  mkdir -p "$RUNNER_TEMP"
  rf="$OSW_ACTIONS/report-findings/report-findings.sh"
  out="$BATS_TEST_TMPDIR/output"
  : >"$out"
}

# gh_artifacts <run started at> <artifact json objects...>: the stubbed API.
gh_artifacts() {
  local started=$1
  shift
  printf '{"artifacts": [%s]}\n' "$(
    IFS=,
    echo "$*"
  )" >"$BATS_TEST_TMPDIR/artifacts.json"
  printf '%s\n' "$started" >"$BATS_TEST_TMPDIR/started"
  osw_stub_handler gh <<HANDLER
case "\$*" in
  *"/attempts/"*) cat "$BATS_TEST_TMPDIR/started" ;;
  *"/artifacts?name="*) cat "$BATS_TEST_TMPDIR/artifacts.json" ;;
  *) exit 1 ;;
esac
HANDLER
}

check() { # check <name> <id> <outcome>
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_REPOSITORY=u-ways/example GITHUB_RUN_ID=1 GITHUB_RUN_ATTEMPT=2 PATH="$PATH" \
    bash -c 'source "$1/lib/common.sh"; source "$1/report-findings/artifacts.sh"; osw_artifact_check "$2" "$3" "$4"' _ "$OSW_ACTIONS" "$@"
}

prepare() { # prepare <tool> <scan> [NAME=value...]
  local tool=$1 scan=$2
  shift 2
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$out" OSW_TODAY=2027-01-30 OSW_TOOL="$tool" OSW_SCAN="$scan" \
    OSW_DOCUMENT="$OSW_SAMPLES/report-findings/grype.pre.json" "$@" "$rf" prepare
}

@test "a name used twice in one job fails before the second upload" {
  prepare grype sca
  assert_success
  prepare grype sca
  assert_failure
  assert_output_contains "The artifact name grype.scan.json is already used in this job. Each call of security.yml in one workflow run needs its own artifact-slug."
}

@test "another artifact with the name from this attempt is a duplicate" {
  gh_artifacts 2027-01-30T10:00:00Z '{"id": 11, "name": "grype.scan.json", "created_at": "2027-01-30T10:01:00Z"}' '{"id": 12, "name": "grype.scan.json", "created_at": "2027-01-30T10:02:00Z"}'
  check grype.scan.json 12 success
  assert_equal "$output" duplicate
  assert_file_contains "$STUB_LOG" "gh api repos/u-ways/example/actions/runs/1/artifacts?name=grype.scan.json&per_page=100" "gh api repos/u-ways/example/actions/runs/1/attempts/2 --jq .run_started_at"
}

@test "another artifact with the name from an earlier attempt only warns" {
  gh_artifacts 2027-01-30T10:00:00Z '{"id": 11, "name": "grype.scan.json", "created_at": "2027-01-30T09:01:00Z"}' '{"id": 12, "name": "grype.scan.json", "created_at": "2027-01-30T10:02:00Z"}'
  check grype.scan.json 12 success
  assert_equal "$output" earlier
}

@test "a failed upload whose name another upload in this attempt took is a duplicate" {
  gh_artifacts 2027-01-30T10:00:00Z '{"id": 11, "name": "grype.scan.json", "created_at": "2027-01-30T10:01:00Z"}'
  check grype.scan.json "" failure
  assert_equal "$output" duplicate
}

@test "the only artifact with the name is fine, and a failed upload with no other is an upload failure" {
  gh_artifacts 2027-01-30T10:00:00Z '{"id": 12, "name": "grype.scan.json", "created_at": "2027-01-30T10:02:00Z"}'
  check grype.scan.json 12 success
  assert_equal "$output" ok
  gh_artifacts 2027-01-30T10:00:00Z
  check grype.scan.json "" failure
  assert_equal "$output" upload-failed
}

@test "an API error is reported as such" {
  osw_stub_handler gh <<<'exit 1'
  check grype.scan.json 12 success
  assert_equal "$output" api-error
}

@test "check-uploads warns once for an earlier attempt and records a duplicate for enforce-gates" {
  osw_stub_handler gh <<HANDLER
case "\$*" in
  *"/attempts/"*) echo 2027-01-30T10:00:00Z ;;
  *"name=grype.scan.json&"*) echo '{"artifacts": [{"id": 1, "name": "grype.scan.json", "created_at": "2027-01-30T09:00:00Z"}, {"id": 2, "name": "grype.scan.json", "created_at": "2027-01-30T10:05:00Z"}]}' ;;
  *"name=grype.scan.sarif&"*) echo '{"artifacts": [{"id": 3, "name": "grype.scan.sarif", "created_at": "2027-01-30T10:04:00Z"}, {"id": 4, "name": "grype.scan.sarif", "created_at": "2027-01-30T10:05:00Z"}]}' ;;
esac
HANDLER
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_REPOSITORY=u-ways/example GITHUB_RUN_ID=1 GITHUB_RUN_ATTEMPT=2 PATH="$PATH" OSW_TOOL=grype OSW_SCAN=sca \
    OSW_JSON=/x/grype.scan.json OSW_JSON_ID=2 OSW_JSON_OUTCOME=success OSW_SARIF=/x/grype.scan.sarif OSW_SARIF_ID=4 OSW_SARIF_OUTCOME=success \
    "$rf" check-uploads
  assert_success
  [[ $(grep -c '^::warning' <<<"$output") -eq 1 ]]
  assert_output_contains "::warning title=Security::The run already holds an artifact named grype.scan.json from an earlier attempt"
  assert_equal "$(jq -c '.' "$RUNNER_TEMP/osw/report/grype.scan/uploads.json")" '[{"name":"grype.scan.json","status":"earlier"},{"name":"grype.scan.sarif","status":"duplicate"}]'
}

@test "grant stages its findings and native reports but no SARIF, and writes no warning" {
  printf '{"tool": "grant"}\n' >"$BATS_TEST_TMPDIR/native.json"
  jq '.tool.name = "grant" | .scan = "licences"' "$OSW_SAMPLES/report-findings/grype.pre.json" >"$BATS_TEST_TMPDIR/grant.pre.json"
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$out" OSW_TODAY=2027-01-30 OSW_TOOL=grant OSW_SCAN=licences \
    OSW_DOCUMENT="$BATS_TEST_TMPDIR/grant.pre.json" OSW_NATIVE_REPORT="$BATS_TEST_TMPDIR/native.json" OSW_SARIF_MODE=none OSW_UPLOAD_SARIF=true \
    "$rf" prepare
  assert_success
  refute_output_contains "::warning"
  assert_equal "$(basename "$(osw_output_get "$out" json)")" grant.scan.json
  assert_equal "$(basename "$(osw_output_get "$out" native)")" grant.scan.native.json
  assert_equal "$(osw_output_get "$out" sarif)" ""
  assert_equal "$(osw_output_get "$out" upload-sarif-file)" ""
  assert_equal "$(cat "$RUNNER_TEMP/osw/artifact-names")" $'grant.scan.json\ngrant.scan.native.json'
}

@test "names with a slug" {
  printf '{}\n' >"$BATS_TEST_TMPDIR/native.json"
  printf '{"runs": [{"results": []}]}\n' >"$BATS_TEST_TMPDIR/native.sarif"
  prepare opengrep sast OSW_SLUG=api OSW_SARIF_MODE=native OSW_NATIVE_SARIF="$BATS_TEST_TMPDIR/native.sarif" OSW_NATIVE_REPORT="$BATS_TEST_TMPDIR/native.json"
  assert_success
  assert_equal "$(cat "$RUNNER_TEMP/osw/artifact-names")" $'opengrep.scan.api.json\nopengrep.scan.api.sarif\nopengrep.scan.api.native.json'
  assert_equal "$(osw_output_get "$out" category)" opengrep-api
}

@test "names without a slug, with a derived SARIF" {
  prepare gitleaks secrets OSW_SARIF_MODE=derived
  assert_success
  assert_equal "$(cat "$RUNNER_TEMP/osw/artifact-names")" $'gitleaks.scan.json\ngitleaks.scan.sarif'
  [[ -s $(osw_output_get "$out" sarif) ]]
}

@test "the upload copy of the SARIF leaves out excluded results while the artifact keeps them" {
  prepare grype sca OSW_SARIF_MODE=derived OSW_EXCLUSIONS="CVE-2026-0002,2027-01-31,waiting"
  assert_success
  assert_equal "$(jq -c '[.runs[0].results[] | [.ruleId, (.suppressions != null)]]' "$(osw_output_get "$out" sarif)")" '[["CVE-2020-1747",false],["CVE-2026-0001",false],["CVE-2026-0002",true]]'
  assert_equal "$(jq -c '[.runs[0].results[].ruleId]' "$(osw_output_get "$out" upload-sarif-file)")" '["CVE-2020-1747","CVE-2026-0001"]'
}

@test "an expired exclusion writes a notice and the finding gates again" {
  prepare grype sca OSW_SARIF_MODE=none OSW_EXCLUSIONS="CVE-2026-0001,2027-01-30" OSW_FAIL_ON=HIGH
  assert_success
  assert_output_contains "::notice title=Security::sca-exclusions line 1: the exclusion of CVE-2026-0001 expired on 2027-01-30; remove the line from sca-exclusions"
  assert_equal "$(jq -c '[.gate.blocking, .findings[1].excluded]' "$(osw_output_get "$out" json)")" '[2,null]'
}

@test "prepare outputs the active counts with a fixable breakdown" {
  prepare grype sca OSW_SARIF_MODE=none OSW_EXCLUSIONS="CVE-2026-0002,2027-01-31"
  assert_success
  assert_equal "$(osw_output_get "$out" counts)" '{"critical":1,"high":1,"medium":0,"low":0,"unknown":0,"fixable":{"critical":1,"high":0,"medium":0,"low":0,"unknown":0}}'
}

@test "sarif-category-from-runs stages the SARIF with no category, so each run keeps its own" {
  prepare codeql codeql OSW_SARIF_MODE=derived OSW_SLUG=api
  assert_success
  assert_equal "$(osw_output_get "$out" category)" codeql-api
  rm -rf "$RUNNER_TEMP/osw"
  : >"$out"
  prepare codeql codeql OSW_SARIF_MODE=derived OSW_SLUG=api OSW_SARIF_CATEGORY_FROM_RUNS=true
  assert_success
  assert_equal "$(osw_output_get "$out" category)" ""
  [[ -n $(osw_output_get "$out" upload-sarif-file) ]] || fail "the upload copy of the SARIF was not staged"
}

@test "merged exclusions name the input each expired line came from" {
  prepare osv-scanner osv-scanner OSW_EXCLUSIONS=$'CVE-2026-0001,2027-01-10\nGHSA-x,2027-02-20' \
    OSW_EXCLUSIONS_SOURCES='{"CVE-2026-0001": "sca-exclusions"}'
  assert_success
  assert_output_contains "::notice title=Security::sca-exclusions: the exclusion of CVE-2026-0001 expired on 2027-01-10; remove the line from sca-exclusions"
  refute_output_contains "osv-scanner-exclusions line"
}

@test "comment-body renders the sticky comment for the prepared document without posting it" {
  prepare grype sca OSW_FAIL_ON=HIGH
  assert_success
  osw_run RUNNER_TEMP="$RUNNER_TEMP" OSW_TOOL=grype OSW_SCAN=sca GITHUB_EVENT_NAME=push PATH="$PATH" "$rf" comment-body
  assert_success
  assert_output_contains "<!-- oss-security-workflows:grype -->" "### SCA: grype"
  assert_equal "$(cat "$STUB_LOG")" ""
}
