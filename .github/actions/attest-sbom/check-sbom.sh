#!/usr/bin/env bash
# Refuses, before signing, an SBOM that the pinned actions/attest (action.yml)
# would refuse (its src/sbom.ts): larger than 16 MiB, or JSON that is neither CycloneDX
# (bomFormat, serialNumber and specVersion) nor SPDX (spdxVersion and SPDXID).
#
# Usage: check-sbom.sh <sbom file>
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$script_dir/../lib/common.sh"

title="Security: attest-sbom"
file=${1:?usage: check-sbom.sh <sbom file>}
limit=$((16 * 1024 * 1024))
[[ -f $file ]] || osw_die "The image SBOM $(basename "$file") was not downloaded." "$title"
size=$(stat -c %s "$file")
((size <= limit)) || osw_die "The image SBOM is $size bytes; actions/attest accepts at most 16 MiB ($limit bytes)." "$title"
jq -e 'type == "object"' "$file" >/dev/null 2>&1 || osw_die "The image SBOM is not a JSON object." "$title"
missing=$(jq -r '
  if has("bomFormat") then [("bomFormat", "serialNumber", "specVersion") as $k | select(has($k) | not) | $k]
  elif has("spdxVersion") or has("SPDXID") then [("spdxVersion", "SPDXID") as $k | select(has($k) | not) | $k]
  else ["bomFormat, serialNumber and specVersion (CycloneDX) or spdxVersion and SPDXID (SPDX)"] end
  | join(", ")' "$file")
[[ -z $missing ]] || osw_die "The image SBOM lacks $missing, which actions/attest needs." "$title"
echo "The image SBOM ($size bytes) is one actions/attest accepts."
