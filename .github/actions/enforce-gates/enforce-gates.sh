#!/usr/bin/env bash
# The last step of every scan job: reads the gate records the reports wrote and
# fails the job with one error per breached gate or duplicate artifact name.
#
# Reads:  RUNNER_TEMP ($RUNNER_TEMP/osw/gates/*.json).
# Writes: outputs summary (JSON keyed by tool: counts, blocking, gate) and
#         errors (JSON array of the error messages); error annotations.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$script_dir/../lib/common.sh"

gates_dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/gates"
records='[]'
if compgen -G "$gates_dir/*.json" >/dev/null; then
  records=$(jq -sc 'sort_by(.tool)' "$gates_dir"/*.json)
fi

summary=$(jq -c 'map({(.tool): {
    counts,
    blocking,
    gate: (if .breached or (.duplicates | length) > 0 then "failed" elif .input == "" then "passed" elif .fail_on == "" then "report-only" else "passed" end)
  }}) | add // {}' <<<"$records")

errors=$(jq -c 'map(
    (if .breached then
      "\(.tool): \(.blocking) blocking \(if .blocking == 1 then "finding breaches" else "findings breach" end) \(.input) (\(.fail_on)). Fix \(if .blocking == 1 then "it" else "them" end), or exclude \(if .blocking == 1 then "it" else "each" end) for a while with \(.exclusions_input)."
    else empty end),
    (.duplicates[] as $name
      | "\(.tool): the artifact \($name) already exists in this run attempt. Give each call of security.yml in one workflow run its own artifact-slug.")
  ) | flatten' <<<"$records")

osw_output summary "$summary"
osw_output errors "$errors"

count=$(jq 'length' <<<"$errors")
if [[ $count -gt 0 ]]; then
  while IFS= read -r message; do osw_error "$message"; done < <(jq -r '.[]' <<<"$errors")
  exit 1
fi
echo "Every gate passed: $(jq -r 'to_entries | map("\(.key) \(.value.gate)") | join(", ") | if . == "" then "no tools ran" else . end' <<<"$summary")."
