#!/usr/bin/env bash
# Lints every Dockerfile, Dockerfile.*, *.Dockerfile and Containerfile under the
# working directory, outside exclude-paths, with the pinned hadolint. Inline
# `# hadolint ignore=` comments are honoured as hadolint defines. hadolint gets
# a configuration file from outside the workspace that ignores nothing, so a
# .hadolint.yaml in the scanned repository is never loaded; the document notes
# name any such file.
#
# Exact command (sample tests/samples/hadolint/iac-planted.native.json):
#   hadolint --config <file with "ignored: []"> --no-fail --format json tests/fixtures/iac/planted/Dockerfile
#
# Reads:  OSW_WORKING_DIRECTORY, OSW_EXCLUDE_PATHS, RUNNER_TEMP.
# Writes: outputs document, native; a summary line when there is nothing to lint.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/paths.sh
source "$lib/paths.sh"

wd=$(osw_path_normalise "${OSW_WORKING_DIRECTORY:-.}")
dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/hadolint"
rm -rf "$dir"
mkdir -p "$dir"
[[ -d $wd ]] || osw_die "working-directory $wd does not exist in the repository." "Security: working-directory"

prune=(-name .git -o -name node_modules)
while IFS= read -r entry; do
  [[ -n $entry ]] && prune+=(-o -path "./$entry")
done < <(osw_exclude_paths "${OSW_EXCLUDE_PATHS:-}")
start=.
[[ $wd == . ]] || start="./$wd"
mapfile -t files < <(find "$start" \( "${prune[@]}" \) -prune -o -type f \
  \( -name Dockerfile -o -name 'Dockerfile.*' -o -name '*.Dockerfile' -o -name Containerfile \) -print | sed 's|^\./||' | LC_ALL=C sort)

version=$(hadolint --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)
config=$(osw_scanner_config hadolint.yaml 'ignored: []')
notes='[]'
while IFS= read -r file; do
  [[ -n $file ]] || continue
  note="hadolint ignored $file: configuration files in the scanned repository are never loaded. Use inline \`# hadolint ignore=\` comments or iac-exclusions."
  osw_notice "$note"
  notes=$(jq -c --arg n "$note" '. + [$n]' <<<"$notes")
done < <(osw_repository_configs . .hadolint.yaml .hadolint.yml)
if [[ ${#files[@]} -eq 0 ]]; then
  printf '[]\n' >"$dir/native.json"
  notes=$(jq -c '. + ["hadolint found no Dockerfiles to lint."]' <<<"$notes")
  osw_summary "hadolint: no Dockerfiles were found under \`$wd\`."
else
  hadolint --config "$config" --no-fail --format json "${files[@]}" >"$dir/native.json" || osw_die "hadolint could not lint the Dockerfiles."
  osw_summary "hadolint linted ${#files[@]} Dockerfile(s) under \`$wd\`."
fi
jq --arg wd "$wd" --arg version "${version:-unknown}" --argjson map "$(cat "$script_dir/severity-map.json")" \
  -f "$script_dir/normalise.jq" "$dir/native.json" | jq --argjson notes "$notes" '.notes = $notes' >"$dir/document.json"
osw_output document "$dir/document.json"
osw_output native "$dir/native.json"
