#!/usr/bin/env bats
# Tests for .github/actions/summarise-result: every Result scenario, with stored
# needs, run and reasons JSON.

load helpers

setup() {
  out="$BATS_TEST_TMPDIR/output"
  summary="$BATS_TEST_TMPDIR/summary.md"
  : >"$out"
  run_all='{"sca":true,"sast":true,"secrets":true,"iac":true,"workflow-lint":true,"container-scan":false,"dependency-review":true,"scorecard":false}'
  reasons='{"container-scan":"not requested (no image or image-artifact)","scorecard":"turned off (scorecard: false)"}'
}

job() { # job <result> [summary json]
  jq -nc --arg r "$1" --arg s "${2:-}" '{result: $r, outputs: (if $s == "" then {} else {summary: $s} end)}'
}

# needs <plan result> [job=result[:summary] ...]: builds a needs object.
needs() {
  local plan=$1 n
  shift
  n=$(jq -nc --arg p "$plan" '{plan: {result: $p, outputs: {}}}')
  local spec name rest result sum
  for spec in "$@"; do
    name=${spec%%=*}
    rest=${spec#*=}
    result=${rest%%:*}
    sum=""
    [[ $rest == *:* ]] && sum=${rest#*:}
    n=$(jq -c --arg k "$name" --argjson v "$(job "$result" "$sum")" '. + {($k): $v}' <<<"$n")
  done
  printf '%s' "$n"
}

summarise() { # summarise <needs json> [run json]
  osw_run GITHUB_OUTPUT="$out" GITHUB_STEP_SUMMARY="$summary" OSW_NEEDS="$1" OSW_RUN="${2:-$run_all}" OSW_REASONS="$reasons" \
    "$OSW_ACTIONS/summarise-result/summarise-result.sh"
}

all_pass() {
  needs success \
    'sca=success:{"grype":{"counts":{},"blocking":0,"gate":"passed"},"grant":{"counts":{},"blocking":0,"gate":"passed"}}' \
    sast=success secrets=success iac=success workflow-lint=success container-scan=skipped dependency-review=success scorecard=skipped
}

@test "everything passes or is skipped: Result succeeds" {
  summarise "$(all_pass)"
  assert_success
  assert_output_contains "| SCA | passed | grype passed, grant passed |" "| Container scan | skipped | not requested (no image or image-artifact) |" "| Scorecard | skipped | turned off (scorecard: false) |"
  assert_equal "$(osw_output_get "$out" results | jq -c '.sca')" '{"result":"passed","detail":"grype passed, grant passed"}'
  assert_file_contains "$summary" "### Security result" "| Plan | passed | inputs valid |"
}

@test "a failed scan fails Result with an error naming it" {
  n=$(all_pass | jq -c '.secrets = {result: "failure", outputs: {summary: "{\"gitleaks\":{\"counts\":{},\"blocking\":1,\"gate\":\"failed\"}}"}}')
  summarise "$n"
  assert_failure
  assert_output_contains "::error title=Security::Secrets failed: gitleaks failed (1 blocking)"
  assert_equal "$(osw_output_get "$out" results | jq -r '.secrets.result')" failed
}

@test "Result detail names grant and its count when licences fail" {
  n=$(all_pass | jq -c '.sca = {result: "failure", outputs: {summary: "{\"grant\":{\"counts\":{},\"blocking\":2,\"gate\":\"failed\"},\"grype\":{\"counts\":{},\"blocking\":0,\"gate\":\"passed\"}}"}}')
  summarise "$n"
  assert_failure
  assert_output_contains "| SCA | failed | grant failed (2 blocking), grype passed |"
}

@test "a scan cancelled by its timeout fails Result and is named" {
  n=$(all_pass | jq -c '.iac.result = "cancelled"')
  summarise "$n"
  assert_failure
  assert_output_contains "::error title=Security::IaC failed: cancelled, for example by its timeout"
}

@test "a planned scan that GitHub skipped fails Result" {
  n=$(all_pass | jq -c '.sast.result = "skipped"')
  summarise "$n"
  assert_failure
  assert_output_contains "::error title=Security::SAST failed: planned but did not run"
}

@test "a failed Plan fails Result and no scan counts as passed" {
  n=$(needs failure sca=skipped sast=skipped)
  summarise "$n" '{}'
  assert_failure
  assert_output_contains "::error title=Security::Plan failed" "| Plan | failed |"
  assert_equal "$(osw_output_get "$out" results | jq -c '[.[].result] | unique')" '["skipped"]'
}

@test "in the merge queue every scan skips and Result passes" {
  n=$(needs success sca=skipped sast=skipped secrets=skipped iac=skipped workflow-lint=skipped container-scan=skipped dependency-review=skipped scorecard=skipped)
  reasons=$(jq -nc '{sca: "skipped in the merge queue: the pull request was already scanned (set scan-in-merge-queue to scan here)"}')
  summarise "$n" '{"sca":false,"sast":false,"secrets":false,"iac":false,"workflow-lint":false,"container-scan":false,"dependency-review":false,"scorecard":false}'
  assert_success
  assert_output_contains "| SCA | skipped | skipped in the merge queue: the pull request was already scanned"
}

@test "only the jobs present in needs are listed" {
  summarise "$(needs success)" '{}'
  assert_success
  assert_equal "$(osw_output_get "$out" results)" "{}"
}

@test "a failed job without a gate summary says it failed before its gates" {
  n=$(all_pass | jq -c '.iac = {result: "failure", outputs: {}}')
  summarise "$n"
  assert_failure
  assert_output_contains "IaC failed: the job failed before its gates; see its log"
}

# --- optional scanners --------------------------------------------------------

# optional <job> <result> [outputs json]: add one optional job to a needs object.
optional() {
  jq -c --arg k "$1" --arg r "$2" --argjson o "${3:-{\}}" '. + {($k): {result: $r, outputs: $o}}'
}

@test "every optional scan is labelled, and a skipped one shows its reason" {
  local n
  n=$(all_pass | optional osv-scanner skipped | optional codeql skipped | optional trufflehog skipped | optional zap skipped | optional attest-sbom skipped)
  reasons='{"osv-scanner":"turned off (osv-scanner: false)","codeql":"runs only on public repositories","trufflehog":"skipped in the merge queue: the pull request was already scanned (set scan-in-merge-queue to scan here)","zap":"turned off (zap: false)","attest-sbom":"runs only outside pull requests and the merge queue"}'
  summarise "$n"
  assert_success
  assert_output_contains "| OSV-Scanner | skipped | turned off (osv-scanner: false) |" "| CodeQL | skipped | runs only on public repositories |" \
    "| TruffleHog | skipped | skipped in the merge queue" "| ZAP API scan | skipped | turned off (zap: false) |" \
    "| SBOM attestation | skipped | runs only outside pull requests and the merge queue |"
}

@test "an optional scan's success, failure and cancellation are reported" {
  local n
  n=$(all_pass | optional zap success '{"summary":"{\"zap\":{\"counts\":{},\"blocking\":0,\"gate\":\"passed\"}}"}' |
    optional trufflehog failure '{"summary":"{\"trufflehog\":{\"counts\":{},\"blocking\":2,\"gate\":\"failed\"}}"}' |
    optional codeql cancelled)
  summarise "$n" "$(jq -c '. + {zap: true, trufflehog: true, codeql: true}' <<<"$run_all")"
  assert_failure
  assert_output_contains "| ZAP API scan | passed | zap passed |" "| TruffleHog | failed | trufflehog failed (2 blocking) |" \
    "| CodeQL | failed | cancelled, for example by its timeout |" "::error title=Security::TruffleHog failed: trufflehog failed (2 blocking)" \
    "::error title=Security::CodeQL failed"
  assert_equal "$(osw_output_get "$out" results | jq -r '.codeql.result')" failed
}

@test "a planned optional scan that was skipped fails Result" {
  summarise "$(all_pass | optional osv-scanner skipped)" "$(jq -c '. + {"osv-scanner": true}' <<<"$run_all")"
  assert_failure
  assert_output_contains "| OSV-Scanner | failed | planned but did not run |"
}

@test "the attestation row shows the subject with its digest and the URL, or the stage that failed" {
  local digest=sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a
  summarise "$(all_pass | optional attest-sbom success "{\"detail\":\"ghcr.io/u-ways/example@$digest https://github.com/u-ways/example/attestations/42\"}")" \
    "$(jq -c '. + {"attest-sbom": true}' <<<"$run_all")"
  assert_success
  assert_output_contains "| SBOM attestation | passed | ghcr.io/u-ways/example@$digest https://github.com/u-ways/example/attestations/42 |"
  summarise "$(all_pass | optional attest-sbom failure '{"detail":"signing failed"}')" "$(jq -c '. + {"attest-sbom": true}' <<<"$run_all")"
  assert_failure
  assert_output_contains "| SBOM attestation | failed | signing failed |" "::error title=Security::SBOM attestation failed: signing failed"
  summarise "$(all_pass | optional attest-sbom failure '{"detail":"preflight failed"}')" "$(jq -c '. + {"attest-sbom": true}' <<<"$run_all")"
  assert_output_contains "| SBOM attestation | failed | preflight failed |"
}
