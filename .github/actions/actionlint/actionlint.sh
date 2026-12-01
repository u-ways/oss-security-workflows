#!/usr/bin/env bash
# Checks every *.yml and *.yaml file in <workflow-lint-root>/.github/workflows/
# with the pinned actionlint, passing the files explicitly. It runs from the
# repository root, so the root's .github/actionlint.yaml applies, and it uses
# the runner's shellcheck when one is on PATH.
#
# Exact command (sample tests/samples/actionlint/workflow-lint-planted.native.json):
#   actionlint -format '{{json .}}' -no-color tests/fixtures/workflow-lint/planted/.github/workflows/triage.yml
#
# Reads:  OSW_ROOT (workflow-lint-root), RUNNER_TEMP.
# Writes: outputs document, native; the linted files as notes.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/paths.sh
source "$lib/paths.sh"

root=$(osw_path_normalise "${OSW_ROOT:-.}")
dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/actionlint"
rm -rf "$dir"
mkdir -p "$dir"
version=$(actionlint --version 2>/dev/null | head -n1)
workflows="$root/.github/workflows"
[[ $root == . ]] && workflows=.github/workflows
mapfile -t files < <(find "$workflows" -maxdepth 1 -type f \( -name '*.yml' -o -name '*.yaml' \) 2>/dev/null | LC_ALL=C sort)

if [[ ${#files[@]} -eq 0 ]]; then
  printf '[]\n' >"$dir/native.json"
  notes='["actionlint found no workflows to check."]'
  osw_summary "actionlint: no workflows were found in \`$workflows\`."
else
  status=0
  actionlint -format '{{json .}}' -no-color "${files[@]}" >"$dir/native.json" || status=$?
  # 1 means problems were found; anything else is a failure to run.
  [[ $status -le 1 ]] || osw_die "actionlint could not check the workflows (exit $status)."
  [[ -s $dir/native.json ]] || printf '[]\n' >"$dir/native.json"
  notes=$(printf '%s\n' "${files[@]}" | jq -R 'select(length > 0) | "Checked: " + .' | jq -sc '.')
  osw_summary "actionlint checked ${#files[@]} workflow(s) in \`$workflows\`."
fi
jq --arg version "${version:-unknown}" --arg root "$root" -f "$script_dir/normalise.jq" "$dir/native.json" |
  jq --argjson notes "$notes" '.notes = $notes' >"$dir/document.json"
osw_output document "$dir/document.json"
osw_output native "$dir/native.json"
