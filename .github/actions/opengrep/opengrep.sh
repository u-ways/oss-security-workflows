#!/usr/bin/env bash
# SAST with the pinned Opengrep, running only local rule files: this
# repository's default rules (unless turned off) and the caller's sast-rules.
# Rule IDs are kept as written (--no-rewrite-rule-ids), so they are global: a
# caller rule may not reuse a default rule's ID, and two caller rules may not
# share one. Opengrep's built-in ignore list (tests/, test/, build/, vendor/,
# dist/ and more) applies when the repository root has no .semgrepignore; the
# summary says so.
#
# Exact command (sample tests/samples/opengrep/sast-planted.native.json, from the
# repository root, with this repository's root .semgrepignore):
#   opengrep scan --config .github/actions/opengrep/rules --config tests/fixtures/sast/rules \
#     --no-rewrite-rule-ids --exclude=/.oss-security-workflows --json-output=<file> \
#     --sarif-output=<file> --quiet tests/fixtures/sast/planted
# --disable-version-check is not passed: the pinned Opengrep accepts it but it is inert.
#
# Reads:  OSW_WORKING_DIRECTORY, OSW_EXCLUDE_PATHS, OSW_SAST_RULES (one path per
#         line, repository-relative), OSW_DEFAULT_RULES (true|false), RUNNER_TEMP.
# Writes: outputs document, native and sarif; $RUNNER_TEMP/osw/opengrep/.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/paths.sh
source "$lib/paths.sh"

wd=$(osw_path_normalise "${OSW_WORKING_DIRECTORY:-.}")
dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/opengrep"
mkdir -p "$dir"
[[ -d $wd ]] || osw_die "working-directory $wd does not exist in the repository." "Security: working-directory"

configs=()
[[ ${OSW_DEFAULT_RULES:-true} == false ]] || configs+=("$script_dir/rules")
caller_rules=()
while IFS= read -r entry; do
  [[ -n $entry ]] || continue
  [[ -e $entry ]] || osw_die "sast-rules names $entry, which does not exist in the repository." "Security: sast-rules"
  caller_rules+=("$entry")
  configs+=("$entry")
done < <(osw_split_paths "${OSW_SAST_RULES:-}")

# rule_ids <path>: "<id>\t<file>" for every rule in the YAML files under path.
rule_ids() {
  local file
  while IFS= read -r file; do
    yq -r '.rules[]?.id' "$file" 2>/dev/null | while IFS= read -r id; do printf '%s\t%s\n' "$id" "$file"; done
  done < <(find "$1" -type f \( -name '*.yaml' -o -name '*.yml' \) | LC_ALL=C sort)
}

declare -A default_ids=() caller_ids=()
clashes=0
if [[ ${OSW_DEFAULT_RULES:-true} != false ]]; then
  while IFS=$'\t' read -r id file; do default_ids[$id]=${file#"$script_dir/"}; done < <(rule_ids "$script_dir/rules")
fi
for entry in "${caller_rules[@]}"; do
  while IFS=$'\t' read -r id file; do
    if [[ -n ${default_ids[$id]:-} ]]; then
      osw_error "The rule ID $id in $file is also the ID of the default rule .github/actions/opengrep/rules/${default_ids[$id]#rules/}. Rule IDs are reported as written, so give your rule another ID." "Security: sast-rules"
      clashes=$((clashes + 1))
    elif [[ -n ${caller_ids[$id]:-} && ${caller_ids[$id]} != "$file" ]]; then
      osw_error "The rule ID $id is defined in both $file and ${caller_ids[$id]}. Give each rule its own ID." "Security: sast-rules"
      clashes=$((clashes + 1))
    else
      caller_ids[$id]=$file
    fi
  done < <(rule_ids "$entry")
done
[[ $clashes -eq 0 ]] || exit 1

args=()
for config in "${configs[@]}"; do args+=(--config "$config"); done
while IFS= read -r exclude; do
  [[ -n $exclude ]] && args+=("$exclude")
done < <(osw_opengrep_excludes "$(osw_exclude_paths "${OSW_EXCLUDE_PATHS:-}")")

opengrep scan "${args[@]}" --no-rewrite-rule-ids --json-output="$dir/native.json" --sarif-output="$dir/native.sarif" --quiet "$wd" >/dev/null ||
  osw_die "Opengrep failed to scan $wd; see the log above."

errors=$(jq -r '[.errors[]? | select(.level == "error")] | length' "$dir/native.json")
[[ $errors -eq 0 ]] || osw_warn "Opengrep reported $errors error(s) while scanning; see opengrep.scan.native.json."

notes='[]'
if [[ ! -f .semgrepignore ]]; then
  note="Opengrep's built-in ignore list applied, because the repository root has no .semgrepignore: test/, tests/, build/, vendor/, dist/, node_modules/, .venv/ and minified files were not scanned. Add a root .semgrepignore, even an empty one, to replace the list."
  notes=$(jq -c --arg n "$note" '. + [$n]' <<<"$notes")
  osw_notice "$note"
fi
suppressed=$(jq '[.runs[]?.results[]? | select(((.suppressions // []) | map(.kind) | index("inSource")) != null)] | length' "$dir/native.sarif")
if [[ $suppressed -gt 0 ]]; then
  notes=$(jq -c --arg n "$suppressed finding(s) were suppressed inline with nosemgrep comments." '. + [$n]' <<<"$notes")
fi

jq -L "$lib" --arg ref "$wd" -f "$script_dir/normalise.jq" "$dir/native.json" | jq --argjson notes "$notes" '.notes = $notes' >"$dir/document.json"
osw_output document "$dir/document.json"
osw_output native "$dir/native.json"
osw_output sarif "$dir/native.sarif"
