#!/usr/bin/env bash
# Scans a syft SBOM with the pinned grype and normalises the matches. grype
# downloads and validates a fresh vulnerability database under RUNNER_TEMP; when
# the database service is unavailable the step fails closed. grype gets an empty
# configuration file from outside the workspace, so a .grype.yaml in the scanned
# repository (ignore rules, another database URL) is never loaded; the document
# notes name any such file.
#
# Exact command (sample tests/samples/grype/sca-planted.native.json):
#   grype -c <empty file> sbom:tests/samples/syft/sca-planted.native.json --by-cve -q -o json=<file>
#   with GRYPE_CHECK_FOR_APP_UPDATE=false and GRYPE_DB_CACHE_DIR=$RUNNER_TEMP/osw/grype-db.
#
# Reads:  OSW_SBOM (syft JSON), OSW_TOOL (grype|grype-image), OSW_SCAN,
#         OSW_WORKING_DIRECTORY (repository scans) or OSW_IMAGE_REF (image scans),
#         RUNNER_TEMP.
# Writes: outputs document and native; $RUNNER_TEMP/osw/<tool>/.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$script_dir/../lib/common.sh"

tool=${OSW_TOOL:-grype}
scan=${OSW_SCAN:-sca}
sbom=${OSW_SBOM:?OSW_SBOM is required}
temp="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw"
dir="$temp/$tool"
mkdir -p "$dir"

export GRYPE_CHECK_FOR_APP_UPDATE=false
export GRYPE_DB_CACHE_DIR="$temp/grype-db"
config=$(osw_scanner_config grype.yaml)
notes='[]'
while IFS= read -r file; do
  [[ -n $file ]] || continue
  note="grype ignored $file: configuration files in the scanned repository are never loaded. Exclude findings with $scan-exclusions."
  osw_notice "$note"
  notes=$(jq -c --arg n "$note" '. + [$n]' <<<"$notes")
done < <(osw_repository_configs . .grype.yaml .grype.yml .grype/config.yaml .grype/config.yml)
grype -c "$config" "sbom:$sbom" --by-cve -q -o "json=$dir/native.json" ||
  osw_die "grype could not scan the SBOM. If its vulnerability database could not be downloaded, re-run the job: no stale database is used."

if [[ $tool == grype-image ]]; then
  wd="" kind=image ref=${OSW_IMAGE_REF:-}
else
  wd=${OSW_WORKING_DIRECTORY:-.} kind=repository ref=${OSW_WORKING_DIRECTORY:-.}
fi
jq --arg wd "$wd" --arg tool "$tool" --arg scan "$scan" --arg kind "$kind" --arg ref "$ref" \
  -f "$script_dir/normalise.jq" "$dir/native.json" | jq --argjson notes "$notes" '.notes += $notes' >"$dir/document.json"
osw_output document "$dir/document.json"
osw_output native "$dir/native.json"
osw_output counts "$(jq -c '{
  critical: ([.findings[] | select(.severity == "CRITICAL")] | length),
  high: ([.findings[] | select(.severity == "HIGH")] | length),
  medium: ([.findings[] | select(.severity == "MEDIUM")] | length),
  low: ([.findings[] | select(.severity == "LOW")] | length),
  unknown: ([.findings[] | select(.severity == "UNKNOWN")] | length)}' "$dir/document.json")"
