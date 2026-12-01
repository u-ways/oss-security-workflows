#!/usr/bin/env bash
# CodeQL from the pinned bundle, in build mode none: one database per language,
# created from the repository root so every SARIF URI is repository-relative,
# with paths (the working directory) and paths-ignore (every exclude-paths
# entry) in the configuration. A language CodeQL finds no source code for (exit
# code 32) is skipped with a note; any other failure is a scanner error. The
# per-language SARIF files are merged into one file with one run per language,
# each with its own category codeql[-<slug>]/language:<language>.
#
# Exact commands (sample tests/samples/codeql/python-planted.native.sarif):
#   codeql database create <db>/python --language=python --build-mode=none --source-root=<workspace> \
#     --codescanning-config=<config> --threads=0 --overwrite
#   codeql database analyze <db>/python codeql/python-queries:codeql-suites/python-code-scanning.qls \
#     --format=sarif-latest --output=<file> --sarif-category=codeql/language:python --threads=0
#
# Usage: codeql.sh config | scan
#
# Reads:  OSW_LANGUAGES (space-separated, from languages.sh), OSW_QUERY_SUITE,
#         OSW_WORKING_DIRECTORY, OSW_EXCLUDE_PATHS, OSW_SLUG, GITHUB_WORKSPACE,
#         RUNNER_TEMP, OSW_VERSIONS_FILE (the pinned version when nothing ran).
# Writes: config: the configuration on stdout; scan: outputs document, sarif
#         and sarif-mode (native, or none when no language was analysed).
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/paths.sh
source "$lib/paths.sh"

wd=$(osw_path_normalise "${OSW_WORKING_DIRECTORY:-.}")
dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/codeql"
slug=${OSW_SLUG:-}
suite=${OSW_QUERY_SUITE:-default}
[[ -n $suite ]] || suite=default

# pack <language>: the query pack's language name.
pack() {
  case $1 in
    c-cpp) echo cpp ;;
    javascript-typescript) echo javascript ;;
    *) echo "$1" ;;
  esac
}

# suite_file <language>: the bundle's suite for codeql-query-suite.
suite_file() {
  local name
  name=$(pack "$1")
  case $suite in
    default) echo "$name-code-scanning.qls" ;;
    *) echo "$name-$suite.qls" ;;
  esac
}

# render_config: the CodeQL configuration, repository-relative like every path
# input. Entries are double-quoted YAML scalars: a path may start with @, which
# cannot start a plain scalar, and validated paths hold no quote or backslash.
render_config() {
  local entry
  if [[ $wd != . ]]; then
    printf 'paths:\n  - "%s"\n' "$wd"
  fi
  printf 'paths-ignore:\n'
  while IFS= read -r entry; do
    [[ -n $entry ]] && printf '  - "%s/**"\n' "$entry"
  done < <(osw_exclude_paths "${OSW_EXCLUDE_PATHS:-}")
}

cmd_scan() {
  local root language status analysed=() notes='[]' note
  root=$(cd "${GITHUB_WORKSPACE:-.}" && pwd)
  rm -rf "$dir"
  mkdir -p "$dir/db" "$dir/sarif"
  render_config >"$dir/config.yml"
  read -r -a languages <<<"${OSW_LANGUAGES:-}"
  for language in "${languages[@]}"; do
    status=0
    codeql database create "$dir/db/$language" --language="$language" --build-mode=none \
      --source-root="$root" --codescanning-config="$dir/config.yml" --threads=0 --overwrite \
      >"$dir/$language.create.log" 2>&1 || status=$?
    if [[ $status == 32 ]]; then
      note="CodeQL found no $language source code in $wd, so it skipped $language."
      osw_notice "$note" "Security: codeql"
      notes=$(jq -c --arg n "$note" '. + [$n]' <<<"$notes")
      continue
    elif [[ $status != 0 ]]; then
      tail -n 50 "$dir/$language.create.log" >&2
      osw_die "CodeQL could not create the $language database (exit code $status). This is a scanner error, not a finding."
    fi
    codeql database analyze "$dir/db/$language" "codeql/$(pack "$language")-queries:codeql-suites/$(suite_file "$language")" \
      --format=sarif-latest --output="$dir/sarif/$language.sarif" \
      --sarif-category="codeql${slug:+-$slug}/language:$language" --threads=0 >"$dir/$language.analyze.log" 2>&1 || {
      tail -n 50 "$dir/$language.analyze.log" >&2
      osw_die "CodeQL could not analyse the $language database. This is a scanner error, not a finding."
    }
    analysed+=("$language")
  done

  local mode=native version files=()
  if [[ ${#analysed[@]} -gt 0 ]]; then
    for language in "${analysed[@]}"; do files+=("$dir/sarif/$language.sarif"); done
    jq -s '{"$schema": .[0]["$schema"], version: .[0].version, runs: [.[].runs[]]}' "${files[@]}" >"$dir/native.sarif"
  else
    mode=none
    printf '{"version": "2.1.0", "runs": []}\n' >"$dir/native.sarif"
  fi
  if command -v codeql >/dev/null; then
    version=$(codeql version --format=terse 2>/dev/null | head -n1) || version=""
  else # nothing to analyse, so the bundle was not installed
    version=$(jq -r '.tools["codeql-bundle"].version // empty' "${OSW_VERSIONS_FILE:-$script_dir/../../../versions.json}" 2>/dev/null || true)
  fi
  jq -L "$lib" --arg ref "$wd" --arg version "${version:-unknown}" -f "$script_dir/normalise.jq" "$dir/native.sarif" |
    jq --argjson notes "$notes" '.notes += $notes' >"$dir/document.json"
  osw_summary "CodeQL analysed \`$wd\` for ${analysed[*]:-no language} with the $suite suite."
  osw_output document "$dir/document.json"
  osw_output sarif "$dir/native.sarif"
  osw_output sarif-mode "$mode"
}

case ${1:-scan} in
  config) render_config ;;
  scan) cmd_scan ;;
  *) osw_die "usage: codeql.sh config | scan" ;;
esac
