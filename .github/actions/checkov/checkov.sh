#!/usr/bin/env bash
# IaC with the pinned checkov binary over Terraform, Kubernetes, Helm, Kustomize,
# Dockerfiles and the other frameworks it detects. The secrets and GitHub Actions
# frameworks are off: gitleaks and zizmor own those. --skip-download keeps
# checkov off the vendor platform (spike S2 traced no outbound connection with
# it). checkov runs from the working directory, where its JSON paths are
# "/<file>" and its SARIF URIs "<file>"; both are made repository-relative.
# checkov loads .checkov.yaml or .checkov.yml from the directory it scans even
# with --config-file, and such a file can name external checks, which are Python
# that checkov imports. Both are deleted from the throwaway checkout before the
# scan, so repository code never runs; the document notes name each one.
#
# Exact command (samples tests/samples/checkov/iac-planted.native.{json,sarif},
# from tests/fixtures/iac/planted):
#   checkov -d . --skip-framework secrets github_actions --skip-path '<regex>' \
#     -o json -o sarif --output-file-path <dir> --soft-fail --compact --quiet --skip-download
# tests/samples/checkov/list.txt holds the check IDs of `checkov --list`.
#
# Reads:  OSW_WORKING_DIRECTORY, OSW_EXCLUDE_PATHS, RUNNER_TEMP.
# Writes: outputs document, native, sarif; notices for skipped frameworks.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/paths.sh
source "$lib/paths.sh"

wd=$(osw_path_normalise "${OSW_WORKING_DIRECTORY:-.}")
dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/checkov"
rm -rf "$dir"
mkdir -p "$dir/out"
[[ -d $wd ]] || osw_die "working-directory $wd does not exist in the repository." "Security: working-directory"

escape() { sed -E 's/[][\.+*?^$(){}|]/\\&/g' <<<"$1"; }
absolute=$(cd "$wd" && pwd)
skips=()
while IFS= read -r entry; do
  [[ -n $entry ]] || continue
  relative=$(osw_relative_to "$wd" "$entry")
  [[ -n $relative && $relative != . ]] || continue
  skips+=(--skip-path "^(\\./|/|$(escape "$absolute")/)?$(escape "$relative")(/|\$)")
done < <(osw_exclude_paths "${OSW_EXCLUDE_PATHS:-}")

notes='[]'
note() {
  osw_notice "$1"
  notes=$(jq -c --arg n "$1" '. + [$n]' <<<"$notes")
}
while IFS= read -r file; do
  [[ -n $file ]] || continue
  rm -rf -- "$file"
  note "checkov ignored $file and removed it before the scan: a checkov configuration file can load external checks, which would run repository code. Use inline checkov:skip comments or iac-exclusions."
done < <(osw_repository_configs "$wd" .checkov.yaml .checkov.yml)
if [[ -n $(find "$wd" -name Chart.yaml -not -path '*/.git/*' -print -quit) ]] && ! command -v helm >/dev/null 2>&1; then
  note "checkov skipped the Helm framework: a Chart.yaml was found but helm is not on PATH."
fi
if [[ -n $(find "$wd" \( -name kustomization.yaml -o -name kustomization.yml \) -not -path '*/.git/*' -print -quit) ]] &&
  ! command -v kustomize >/dev/null 2>&1 && ! command -v kubectl >/dev/null 2>&1; then
  note "checkov skipped the Kustomize framework: a kustomization file was found but neither kustomize nor kubectl is on PATH."
fi

(cd "$wd" && checkov -d . --skip-framework secrets github_actions "${skips[@]}" -o json -o sarif \
  --output-file-path "$dir/out" --soft-fail --compact --quiet --skip-download >/dev/null) ||
  osw_die "checkov failed to scan $wd; see the log above."

[[ -f $dir/out/results_json.json ]] || printf '{"results": {"failed_checks": []}}\n' >"$dir/out/results_json.json"
[[ -f $dir/out/results_sarif.sarif ]] || printf '{"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Checkov", "rules": []}}, "results": []}]}\n' >"$dir/out/results_sarif.sarif"
cp "$dir/out/results_json.json" "$dir/native.json"
jq -L "$lib" --arg wd "$wd" 'include "sarif"; rewrite_uris($wd)' "$dir/out/results_sarif.sarif" >"$dir/native.sarif"

version=$(checkov --version 2>/dev/null | tail -n1)
jq --arg wd "$wd" --arg version "${version:-unknown}" --argjson map "$(cat "$script_dir/severity-map.json")" \
  -f "$script_dir/normalise.jq" "$dir/native.json" | jq --argjson notes "$notes" '.notes = $notes' >"$dir/document.json"
osw_output document "$dir/document.json"
osw_output native "$dir/native.json"
osw_output sarif "$dir/native.sarif"
