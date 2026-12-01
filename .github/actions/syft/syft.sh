#!/usr/bin/env bash
# The SBOM step: builds an SBOM with syft, never running repository code, and
# stages it as the syft.sbom[.<slug>].cdx.json and .syft.json artifacts (or
# syft-image.sbom… for images). Directory mode checks lockfile coverage first.
#
# Exact command (sample tests/samples/syft/sca-planted.native.json, from the
# repository root with working-directory tests/fixtures/sca/planted):
#   syft scan dir:tests/fixtures/sca/planted -q --exclude './.oss-security-workflows/**' \
#     -o syft-json=<file> -o cyclonedx-json@1.6=<file>
#
# Usage: syft.sh scan | check-uploads
#
# Reads:  OSW_MODE (dir), OSW_WORKING_DIRECTORY, OSW_EXCLUDE_PATHS, OSW_LICENCES
#         (true turns on remote licence lookups), OSW_REQUIRE_LOCKFILES, OSW_SLUG,
#         OSW_SBOM_ID, OSW_SBOM_OUTCOME, OSW_CDX_ID, OSW_CDX_OUTCOME (check-uploads),
#         RUNNER_TEMP, GH_TOKEN and GITHUB_* for the artifacts API.
# Writes: outputs sbom, sbom-cdx, sbom-syft, sbom-artifact, sbom-json-artifact,
#         packages, packages-file, dir;
#         $RUNNER_TEMP/osw/gates/syft.json (duplicate names only).
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/paths.sh
source "$lib/paths.sh"
# shellcheck source=SCRIPTDIR/../report-findings/artifacts.sh
source "$script_dir/../report-findings/artifacts.sh"

mode=${OSW_MODE:-dir}
wd=$(osw_path_normalise "${OSW_WORKING_DIRECTORY:-.}")
slug=${OSW_SLUG:-}
tool=syft
[[ $mode == image ]] && tool=syft-image
temp="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw"
dir="$temp/$tool"
cdx_name="$tool.sbom${slug:+.$slug}.cdx.json"
json_name="$tool.sbom${slug:+.$slug}.syft.json"

cmd_scan() {
  rm -rf "$dir"
  mkdir -p "$dir/stage"
  export SYFT_CHECK_FOR_APP_UPDATE=false
  local -a args=()
  if [[ $mode == dir ]]; then
    [[ -d $wd ]] || osw_die "working-directory $wd does not exist in the repository." "Security: working-directory"
    OSW_DETECT_MODE=lockfiles "$script_dir/detect-lockfiles.sh"
    local exclude
    while IFS= read -r exclude; do
      [[ -n $exclude ]] && args+=(--exclude "$exclude")
    done < <(osw_syft_excludes "$wd" "$(osw_exclude_paths "${OSW_EXCLUDE_PATHS:-}")")
    if [[ ${OSW_LICENCES:-false} == true ]]; then
      export SYFT_PYTHON_SEARCH_REMOTE_LICENSES=true SYFT_JAVASCRIPT_SEARCH_REMOTE_LICENSES=true SYFT_GOLANG_SEARCH_REMOTE_LICENSES=true
    fi
    syft scan "dir:$wd" -q "${args[@]}" -o "syft-json=$dir/sbom.syft.json" -o "cyclonedx-json@1.6=$dir/sbom.cdx.json" ||
      osw_die "syft could not build an SBOM of $wd."
    jq --arg wd "$wd" -f "$script_dir/normalise.jq" "$dir/sbom.syft.json" >"$dir/packages.json"
    OSW_DETECT_MODE=packages OSW_PACKAGES="$dir/packages.json" "$script_dir/detect-lockfiles.sh"
  else
    osw_die "Unknown syft mode $mode."
  fi

  osw_artifact_register "$cdx_name" || exit 1
  osw_artifact_register "$json_name" || exit 1
  cp "$dir/sbom.cdx.json" "$dir/stage/$cdx_name"
  cp "$dir/sbom.syft.json" "$dir/stage/$json_name"
  osw_output sbom "$dir/sbom.syft.json"
  osw_output sbom-cdx "$dir/stage/$cdx_name"
  osw_output sbom-syft "$dir/stage/$json_name"
  osw_output sbom-artifact "$cdx_name"
  osw_output sbom-json-artifact "$json_name"
  osw_output packages "$(jq '.packages | length' "$dir/packages.json")"
  osw_output packages-file "$dir/packages.json"
  osw_output dir "$dir"
  osw_summary "SBOM: $(jq '.packages | length' "$dir/packages.json") packages in \`$wd\` (artifacts \`$cdx_name\` and \`$json_name\`)."
}

cmd_check_uploads() {
  local duplicates=() name id outcome status
  for spec in "$cdx_name|${OSW_CDX_ID:-}|${OSW_CDX_OUTCOME:-}" "$json_name|${OSW_SBOM_ID:-}|${OSW_SBOM_OUTCOME:-}"; do
    IFS='|' read -r name id outcome <<<"$spec"
    status=$(osw_artifact_check "$name" "$id" "$outcome")
    case $status in
      duplicate) duplicates+=("$name") ;;
      earlier) osw_warn "The run already holds an artifact named $name from an earlier attempt; this attempt uploaded another one." ;;
      upload-failed) osw_warn "The upload of the artifact $name failed." ;;
      api-error) osw_warn "Could not list the run's artifacts to check $name for a duplicate name." ;;
    esac
  done
  mkdir -p "$temp/gates"
  jq -n --arg tool "$tool" --argjson dups "$(printf '%s\n' "${duplicates[@]}" | jq -R . | jq -sc 'map(select(length > 0))')" '{
      tool: $tool, scan: "sca", label: "SBOM", input: "", exclusions_input: "", fail_on: "",
      breached: false, blocking: 0, default: {fail_on: "", breached: false, blocking: 0},
      counts: {critical: 0, high: 0, medium: 0, low: 0, unknown: 0, excluded: 0}, duplicates: $dups
    }' >"$temp/gates/$tool.json"
}

case ${1:-} in
  scan) cmd_scan ;;
  check-uploads) cmd_check_uploads ;;
  *) osw_die "usage: syft.sh scan | check-uploads" ;;
esac
