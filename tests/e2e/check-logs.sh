#!/usr/bin/env bash
# Fails when the planted TruffleHog value appears in the log of any TruffleHog
# job of the current run attempt. It lists the attempt's jobs through the
# Actions API, downloads the log of each completed job that ran (a skipped job
# has no log) whose name ends in "TruffleHog" or is "Gate tests (trufflehog)",
# the one job where a verifier confirms the planted value, and searches it
# with grep -F. The value is read from the fixture file at run time and never
# printed. The calling job needs every such job, so all have completed.
#
# Usage: tests/e2e/check-logs.sh
#
# Reads:  GH_TOKEN (actions: read), GITHUB_REPOSITORY, GITHUB_RUN_ID,
#         GITHUB_RUN_ATTEMPT, OSW_PLANTED_FILE (default: the TruffleHog
#         planted fixture).
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
repository=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}
run_id=${GITHUB_RUN_ID:?GITHUB_RUN_ID is required}
attempt=${GITHUB_RUN_ATTEMPT:-1}
planted_file=${OSW_PLANTED_FILE:-$repo_root/tests/fixtures/trufflehog/planted/settings.env}

value=$(sed -nE 's/^OSW_FIXTURE_TOKEN=(oswfixture_[0-9a-f]{32})$/\1/p' "$planted_file")
[[ -n $value ]] || {
  echo "::error title=E2E logs::no planted value in $planted_file"
  exit 1
}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%s\n' "$value" >"$work/pattern"

jobs=$(gh api --paginate "repos/$repository/actions/runs/$run_id/attempts/$attempt/jobs?per_page=100" --jq '.jobs[]' |
  jq -r 'select((.name | test("TruffleHog$|^Gate tests \\(trufflehog\\)$")) and .status == "completed" and .conclusion != "skipped")
    | [(.id | tostring), .name] | @tsv')
[[ -n $jobs ]] || {
  echo "::error title=E2E logs::no TruffleHog job in run $run_id attempt $attempt"
  exit 1
}
failures=0
while IFS=$'\t' read -r id name; do
  # Logs hold terminal escape sequences, which gh refuses to print unless told;
  # a gh without that flag prints them anyway.
  if ! gh api --allow-escape-sequences "repos/$repository/actions/jobs/$id/logs" >"$work/log" 2>/dev/null &&
    ! gh api "repos/$repository/actions/jobs/$id/logs" >"$work/log" 2>/dev/null; then
    echo "::error title=E2E logs::could not download the log of $name"
    failures=$((failures + 1))
  elif grep -qF -f "$work/pattern" "$work/log"; then
    echo "::error title=E2E logs::the planted TruffleHog value appears in the log of $name"
    failures=$((failures + 1))
  else
    echo "ok: the planted value is absent from the log of $name"
  fi
done <<<"$jobs"
exit $((failures > 0))
