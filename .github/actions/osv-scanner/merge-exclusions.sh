#!/usr/bin/env bash
# Merges sca-exclusions into osv-scanner-exclusions for the OSV-Scanner report,
# so one exclusion line covers the same flaw for grype and OSV-Scanner. Plan has
# validated each input on its own. An ID listed in both counts once, and the
# osv-scanner-exclusions line wins, because it is the more specific choice. The
# osv-scanner-exclusions text comes first and unchanged, so its line numbers
# stay right in notices; each sca-exclusions ID is recorded in the sources
# output, so its expiry notice names sca-exclusions.
#
# Reads:  OSW_SCA_EXCLUSIONS, OSW_OSV_SCANNER_EXCLUSIONS.
# Writes: outputs exclusions (the merged lines) and exclusions-sources (JSON
#         object: ID to the input it came from, for sca-exclusions lines).
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$script_dir/../lib/common.sh"

line_id() { # line_id <line>: the trimmed ID of an exclusion line, or nothing.
  local line
  line=$(osw_trim "${1%$'\r'}")
  [[ -n $line && $line != '#'* ]] || return 0
  osw_trim "${line%%,*}"
}

osv=${OSW_OSV_SCANNER_EXCLUSIONS:-}
merged=$osv
sources='{}'
declare -A osv_ids=()
while IFS= read -r line || [[ -n $line ]]; do
  id=$(line_id "$line")
  [[ -z $id ]] || osv_ids[$id]=1
done <<<"$osv"
while IFS= read -r line || [[ -n $line ]]; do
  id=$(line_id "$line")
  [[ -n $id && -z ${osv_ids[$id]:-} ]] || continue
  merged+=$'\n'$line
  sources=$(jq -c --arg id "$id" '. + {($id): "sca-exclusions"}' <<<"$sources")
done <<<"${OSW_SCA_EXCLUSIONS:-}"

osw_output_multiline exclusions "$merged"
osw_output exclusions-sources "$sources"
