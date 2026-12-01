#!/usr/bin/env bash
# The Result job: one table of every scan with its outcome and detail, the
# results output, and the single pass or fail a ruleset requires. Result fails
# when Plan did not succeed, when a scan job ended other than success or
# skipped, or when Plan's run output planned a job that GitHub skipped.
#
# Reads:  OSW_NEEDS (toJSON(needs)), OSW_RUN (Plan's run output),
#         OSW_REASONS (Plan's reasons output).
# Writes: output results (JSON keyed by scan job id: {result, detail}); the
#         table to the step summary and the log; ::error title=Security:: per
#         failed scan.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$script_dir/../lib/common.sh"

needs=${OSW_NEEDS:-'{}'}
run=${OSW_RUN:-}
reasons=${OSW_REASONS:-}
jq -e 'type == "object"' >/dev/null 2>&1 <<<"$run" || run='{}'
jq -e 'type == "object"' >/dev/null 2>&1 <<<"$reasons" || reasons='{}'

results=$(jq -c --argjson run "$run" --argjson reasons "$reasons" '
  def labels: {
    "sca": "SCA", "sast": "SAST", "secrets": "Secrets", "iac": "IaC", "workflow-lint": "Workflow lint",
    "container-scan": "Container scan", "dependency-review": "Dependency review", "scorecard": "Scorecard",
    "osv-scanner": "OSV-Scanner", "codeql": "CodeQL", "trufflehog": "TruffleHog", "zap": "ZAP API scan",
    "attest-sbom": "SBOM attestation"
  };
  # A scan job reports its gates in the summary output; the attestation job,
  # which has no gate, reports what it signed or the stage that failed in detail.
  def tool_detail:
    (.outputs.summary // "" | (try fromjson catch null)) as $summary
    | if (.outputs.detail // "") != "" then .outputs.detail
      elif ($summary | type) == "object" and ($summary | length) > 0 then
        [$summary | to_entries[] | "\(.key) \(.value.gate)" + (if (.value.blocking // 0) > 0 then " (\(.value.blocking) blocking)" else "" end)] | join(", ")
      else null end;
  (.plan.result // "skipped") as $plan
  | . as $needs
  | [labels | keys_unsorted[] | . as $k | select($needs | has($k))] as $jobs
  | reduce $jobs[] as $job ({};
      $needs[$job] as $n
      | ($n.result // "skipped") as $r
      | ($run[$job] // false) as $planned
      | . + {($job): (
          if $plan != "success" then {result: "skipped", detail: "not run: Plan failed"}
          elif $r == "success" then {result: "passed", detail: ($n | tool_detail // "passed")}
          elif $r == "failure" then {result: "failed", detail: ($n | tool_detail // "the job failed before its gates; see its log")}
          elif $r == "cancelled" then {result: "failed", detail: "cancelled, for example by its timeout"}
          elif $planned then {result: "failed", detail: "planned but did not run"}
          else {result: "skipped", detail: ($reasons[$job] // "skipped")}
          end)})
' <<<"$needs")

plan_result=$(jq -r '.plan.result // "skipped"' <<<"$needs")
label() {
  case $1 in
    sca) echo "SCA" ;; sast) echo "SAST" ;; secrets) echo "Secrets" ;; iac) echo "IaC" ;;
    workflow-lint) echo "Workflow lint" ;; container-scan) echo "Container scan" ;;
    dependency-review) echo "Dependency review" ;; scorecard) echo "Scorecard" ;;
    osv-scanner) echo "OSV-Scanner" ;; codeql) echo "CodeQL" ;; trufflehog) echo "TruffleHog" ;;
    zap) echo "ZAP API scan" ;; attest-sbom) echo "SBOM attestation" ;; *) echo "$1" ;;
  esac
}

table=$(
  echo "### Security result"
  echo ""
  echo "| Scan | Result | Detail |"
  echo "|---|---|---|"
  if [[ $plan_result == success ]]; then
    echo "| Plan | passed | inputs valid |"
  else
    echo "| Plan | failed | the inputs named in the Plan job's errors are invalid |"
  fi
  while IFS=$'\x1f' read -r job result detail; do
    echo "| $(label "$job") | $result | ${detail//|/\\|} |"
  done < <(jq -r 'to_entries[] | [.key, .value.result, .value.detail] | join("\u001f")' <<<"$results")
)
printf '%s\n' "$table"
osw_summary "$table"
osw_output results "$results"

failed=0
if [[ $plan_result != success ]]; then
  osw_error "Plan failed: fix the inputs it named, then re-run. No scan ran."
  failed=1
fi
while IFS=$'\x1f' read -r job detail; do
  osw_error "$(label "$job") failed: $detail"
  failed=1
done < <(jq -r 'to_entries[] | select(.value.result == "failed") | [.key, .value.detail] | join("\u001f")' <<<"$results")
exit "$failed"
