#!/usr/bin/env bash
# Audits the GitHub Actions workflows and actions under workflow-lint-root with
# the pinned zizmor, using the job token for its online audits (impostor
# commits, known-vulnerable actions). The pinned zizmor collects only
# <root>/.github/workflows/ and the repository's actions when <root> is the git
# root, and the directory's workflows and action definitions for a
# sub-directory (spike S2), so the root is passed as is. Inline
# `# zizmor: ignore[...]` comments and the root's .github/zizmor.yml apply.
#
# Exact command (sample tests/samples/zizmor/workflow-lint-planted.native.json):
#   zizmor --format json-v1 --no-exit-codes --offline tests/fixtures/workflow-lint/planted
# (CI runs it online, with GH_TOKEN.)
#
# Reads:  OSW_ROOT (workflow-lint-root), GH_TOKEN, RUNNER_TEMP.
# Writes: outputs document, native; the linted files as notes.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/paths.sh
source "$lib/paths.sh"

root=$(osw_path_normalise "${OSW_ROOT:-.}")
dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/zizmor"
rm -rf "$dir"
mkdir -p "$dir"
[[ -d $root ]] || osw_die "workflow-lint-root $root does not exist in the repository." "Security: workflow-lint-root"
version=$(zizmor --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)

notes='[]'
if [[ ! -d $root/.github/workflows && -z $(find "$root" -maxdepth 3 \( -name action.yml -o -name action.yaml \) -not -path '*/.oss-security-workflows/*' -print -quit) ]]; then
  printf '[]\n' >"$dir/native.json"
  notes='["zizmor found no workflows or actions to audit."]'
  osw_summary "zizmor: no workflows were found under \`$root\`."
else
  online=()
  [[ -n ${GH_TOKEN:-} ]] || online=(--offline)
  zizmor --format json-v1 --no-exit-codes --no-progress "${online[@]}" "$root" >"$dir/native.json" 2>"$dir/log.txt" ||
    {
      sed 's/\x1b\[[0-9;]*m//g' "$dir/log.txt" | tail -n 5
      osw_die "zizmor could not audit $root."
    }
  mapfile -t audited < <(sed 's/\x1b\[[0-9;]*m//g' "$dir/log.txt" | sed -nE 's/.*completed (.*)$/\1/p' | sed 's|^\./||' | LC_ALL=C sort -u)
  notes=$(printf '%s\n' "${audited[@]}" | jq -R 'select(length > 0) | "Audited: " + .' | jq -sc '.')
  osw_summary "zizmor audited ${#audited[@]} file(s) under \`$root\`."
fi
jq --arg version "${version:-unknown}" --arg root "$root" -f "$script_dir/normalise.jq" "$dir/native.json" |
  jq --argjson notes "$notes" '.notes = $notes' >"$dir/document.json"
osw_output document "$dir/document.json"
osw_output native "$dir/native.json"
