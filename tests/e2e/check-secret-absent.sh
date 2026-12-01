#!/usr/bin/env bash
# The TruffleHog gate test's leak check: the report holds a verified finding,
# and the planted value appears in none of the staged report files, the step
# summaries of this job, or the pull request comment body rendered offline by
# report-findings.sh comment-body. The value is read from the fixture file and
# never printed.
#
# Usage: tests/e2e/check-secret-absent.sh <artifact slug>
#
# Reads:  RUNNER_TEMP, OSW_PLANTED_FILE (default: the TruffleHog planted fixture).
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
slug=${1:?usage: check-secret-absent.sh <artifact slug>}
temp=${RUNNER_TEMP:?RUNNER_TEMP is required}
planted_file=${OSW_PLANTED_FILE:-$repo_root/tests/fixtures/trufflehog/planted/settings.env}
report="$temp/osw/report/trufflehog.scan.$slug"

value=$(sed -nE 's/^OSW_FIXTURE_TOKEN=(oswfixture_[0-9a-f]{32})$/\1/p' "$planted_file")
[[ -n $value ]] || {
  echo "::error title=Leak check::no planted value in $planted_file"
  exit 1
}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%s\n' "$value" >"$work/pattern"

failures=0
if jq -e '[.findings[] | select(.severity == "CRITICAL" and (.title | endswith("secret, verified")))] | length > 0' "$report/trufflehog.scan.$slug.json" >/dev/null 2>&1; then
  echo "ok: the report holds a verified finding"
else
  echo "::error title=Leak check::the report holds no verified finding"
  failures=$((failures + 1))
fi
OSW_TOOL=trufflehog OSW_SCAN=trufflehog OSW_SLUG=$slug "$repo_root/.github/actions/report-findings/report-findings.sh" comment-body >"$work/comment.md"
[[ -s $work/comment.md ]] || {
  echo "::error title=Leak check::the comment body is empty"
  failures=$((failures + 1))
}
targets=("$work/comment.md" "$report")
[[ ! -d $temp/_runner_file_commands ]] || targets+=("$temp/_runner_file_commands")
if grep -rqF -f "$work/pattern" "${targets[@]}"; then
  echo "::error title=Leak check::the planted value appears in the reports, a step summary or the comment body"
  failures=$((failures + 1))
else
  echo "ok: the planted value is absent from the staged reports, the step summaries and the comment body"
fi
exit $((failures > 0))
