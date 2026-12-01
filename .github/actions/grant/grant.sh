#!/usr/bin/env bash
# Checks the SBOM's licences against a policy with the pinned grant.
#
# Exact command (samples tests/samples/grant/licences-*.native.json, on syft JSON
# built with remote licence lookups):
#   grant check <syft.json> -c .github/actions/grant/default-policy.yaml -o json -f <file> --dry-run --no-output -q
#
# Usage: grant.sh check-policy | scan
#
# Reads:  OSW_POLICY (licences-policy, relative to the repository root; empty for
#         the default policy), OSW_SBOM (syft JSON), OSW_PACKAGES (the syft
#         normaliser's output), OSW_WORKING_DIRECTORY, RUNNER_TEMP.
# Writes: outputs document and native; $RUNNER_TEMP/osw/grant/.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$script_dir/../lib/common.sh"

policy=${OSW_POLICY:-}

check_policy() {
  if [[ -n $policy && ! -f $policy ]]; then
    osw_die "licences-policy names $policy, which does not exist in the repository. Give a grant policy file relative to the repository root, or leave the input empty for the default policy." "Security: licences-policy"
  fi
}

scan() {
  check_policy
  local dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/grant" packages=${OSW_PACKAGES:-}
  mkdir -p "$dir"
  [[ -n $policy ]] || policy="$script_dir/default-policy.yaml"
  grant check "${OSW_SBOM:?OSW_SBOM is required}" -c "$policy" -o json -f "$dir/native.json" --dry-run --no-output -q ||
    osw_die "grant could not check the SBOM's licences."
  [[ -f $packages ]] || {
    packages="$dir/packages.json"
    printf '{"packages": []}\n' >"$packages"
  }
  jq --arg wd "${OSW_WORKING_DIRECTORY:-.}" --slurpfile packages "$packages" -f "$script_dir/normalise.jq" "$dir/native.json" >"$dir/document.json"
  osw_output document "$dir/document.json"
  osw_output native "$dir/native.json"
}

case ${1:-scan} in
  check-policy) check_policy ;;
  scan) scan ;;
  *) osw_die "usage: grant.sh check-policy | scan" ;;
esac
