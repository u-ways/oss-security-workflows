#!/usr/bin/env bash
# Secrets with the pinned TruffleHog, over the commits that gitleaks reads (see
# range.sh), reporting verified results by default. Verification sends each
# candidate to its issuer, or to a custom detector's endpoint. The raw output
# stays in a mode-0600 file outside the workspace until redact.sh reduces it to
# an allow-list and deletes it; no native report is ever uploaded.
#
# Exact command (sample tests/samples/trufflehog/verified.native.jsonl, from the
# repository root):
#   trufflehog filesystem tests/fixtures/trufflehog/planted --exclude-paths <file> --results=verified \
#     --json --no-update --fail-on-scan-errors --log-level=0 --config tests/fixtures/trufflehog/detectors.yaml
#
# Without --fail, exit code 0 is a finished scan and anything else a scanner
# error; the gate decides on findings.
#
# Usage: trufflehog.sh check-config | scan
#
# Reads:  OSW_CONFIG (trufflehog-config), OSW_RESULTS, OSW_HISTORY,
#         OSW_WORKING_DIRECTORY, OSW_EXCLUDE_PATHS, OSW_EVENT_NAME,
#         OSW_EVENT_PATH, OSW_DEFAULT_BRANCH, RUNNER_TEMP.
# Writes: scan: output document; $RUNNER_TEMP/osw/trufflehog/.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/paths.sh
source "$lib/paths.sh"

dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/trufflehog"
raw="$dir/raw.jsonl"
config=${OSW_CONFIG:-}
wd=$(osw_path_normalise "${OSW_WORKING_DIRECTORY:-.}")

cmd_check_config() {
  if [[ -n $config && ! -f $config ]]; then
    osw_die "trufflehog-config names $config, which does not exist in the repository." "Security: trufflehog-config"
  fi
  [[ -d $wd ]] || osw_die "working-directory $wd does not exist in the repository." "Security: working-directory"
}

cmd_scan() {
  cmd_check_config
  umask 077
  rm -rf "$dir"
  mkdir -p "$dir"
  local log="$dir/trufflehog.log" status=0 version
  trap 'rm -f "$raw"' EXIT
  "$script_dir/range.sh" "$dir"
  local -a args=()
  mapfile -t args <"$dir/source.args"
  [[ -z $config ]] || args+=(--config "$config")
  trufflehog "${args[@]}" --results="${OSW_RESULTS:-verified}" --json --no-update \
    --fail-on-scan-errors --log-level=0 >"$raw" 2>"$log" || status=$?
  version=$(trufflehog --version 2>&1 | sed -nE 's/^trufflehog v?([0-9][^ ]*).*/\1/p' | head -n1)
  "$script_dir/redact.sh" "$raw" "$log" "$dir" "$wd" "${version:-unknown}"
  [[ $status == 0 ]] || osw_die "TruffleHog failed with exit code $status. This is a scanner error, not a finding."
  osw_summary "TruffleHog scanned $(case ${args[0]} in filesystem) printf 'the working tree of `%s`' "$wd" ;; *) printf 'the commits of `%s`' "$wd" ;; esac) for ${OSW_RESULTS:-verified} secrets."
  osw_output document "$dir/document.json"
}

case ${1:-scan} in
  check-config) cmd_check_config ;;
  scan) cmd_scan ;;
  *) osw_die "usage: trufflehog.sh check-config | scan" ;;
esac
