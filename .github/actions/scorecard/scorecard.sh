#!/usr/bin/env bash
# Runs the pinned OpenSSF Scorecard CLI against the repository's default branch
# and normalises the checks. It authenticates with SCORECARD_TOKEN when set and
# with the job token otherwise. Results are not published to the OpenSSF API.
#
# Exact command (sample tests/samples/scorecard/public-repo.native.json):
#   GITHUB_AUTH_TOKEN=<token> scorecard --repo=github.com/u-ways/oss-security-workflows --format=json --show-details
#
# Reads:  OSW_REPOSITORY, OSW_SCORECARD_TOKEN, OSW_TOKEN, RUNNER_TEMP.
# Writes: outputs document, native.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$script_dir/../lib/common.sh"

repo=${OSW_REPOSITORY:?OSW_REPOSITORY is required}
dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/scorecard"
mkdir -p "$dir"
token=${OSW_SCORECARD_TOKEN:-${OSW_TOKEN:-}}
[[ -n $token ]] || osw_die "Scorecard needs a token: SCORECARD_TOKEN or the job token."

GITHUB_AUTH_TOKEN=$token scorecard --repo="github.com/$repo" --format=json --show-details >"$dir/native.json" 2>"$dir/log.txt" || {
  tail -n 5 "$dir/log.txt" >&2
  osw_die "Scorecard could not score github.com/$repo."
}
jq --argjson map "$(cat "$script_dir/risk-map.json")" -f "$script_dir/normalise.jq" "$dir/native.json" >"$dir/document.json"
osw_summary "Scorecard: aggregate score $(jq -r '.score' "$dir/native.json")/10 for github.com/$repo."
osw_output document "$dir/document.json"
osw_output native "$dir/native.json"
