#!/usr/bin/env bash
# Reviews the dependencies a pull request adds through the dependency graph
# compare API, with the job token: GET repos/{repo}/dependency-graph/compare/{base}...{head}.
# Commit SHAs are used because branch names with "/" answer 404. A 403 means the
# feature is not available on the repository (the dependency graph is off, or a
# private repository lacks it): that is a notice, not a failure. Any other API
# error fails the step.
#
# Reads:  OSW_REPOSITORY, OSW_BASE_SHA, OSW_HEAD_SHA, GH_TOKEN, RUNNER_TEMP.
# Writes: outputs document, native and available; a notice and a summary line
#         when the review cannot run.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$script_dir/../lib/common.sh"

repo=${OSW_REPOSITORY:?OSW_REPOSITORY is required}
base=${OSW_BASE_SHA:?OSW_BASE_SHA is required}
head=${OSW_HEAD_SHA:?OSW_HEAD_SHA is required}
dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/dependency-review"
mkdir -p "$dir"
ref="${base:0:7}...${head:0:7}"

if gh api "repos/$repo/dependency-graph/compare/$base...$head" >"$dir/native.json" 2>"$dir/error.txt"; then
  available=true
else
  if grep -q 'HTTP 403' "$dir/error.txt"; then
    available=false
    osw_notice "Dependency review is not available on this repository: the dependency graph is off, or a private repository does not have it. The review did not run."
    osw_summary "Dependency review: not available on this repository (the compare API answered 403)."
    printf '[]\n' >"$dir/native.json"
  else
    osw_die "The dependency graph compare API failed for $ref: $(head -c 300 "$dir/error.txt" | tr '\n' ' ')"
  fi
fi

jq --arg ref "$ref" -f "$script_dir/normalise.jq" "$dir/native.json" >"$dir/document.json"
if [[ $available == false ]]; then
  jq '.notes = ["Dependency review is not available on this repository."]' "$dir/document.json" >"$dir/document.tmp" && mv "$dir/document.tmp" "$dir/document.json"
fi
osw_output document "$dir/document.json"
osw_output native "$dir/native.json"
osw_output available "$available"
