#!/usr/bin/env bash
# Secrets with the pinned gitleaks: the working tree with `gitleaks dir`, and the
# commits a change adds with `gitleaks git`, both with --redact. The two reports
# are merged, deduplicated by file, start line and rule, keeping the history
# finding because it names the commit.
#
# Exact commands (samples tests/samples/gitleaks/{tree,history}.native.json):
#   gitleaks dir tests/fixtures/secrets/planted --config <cfg> --redact --exit-code 0 --no-banner \
#     --report-format json --report-path <file>
#   gitleaks git . --config <cfg> --log-opts="<range> -- <working-directory>" --redact --exit-code 0 \
#     --no-banner --report-format json --report-path <file>
#
# History ranges (secrets-history: changes): pull_request and pull_request_target
# scan <base>..<head>, fetching refs/pull/<n>/head without checkout when the head
# is missing (the whole history, with a notice, if that fails); push scans
# <before>..<after>, or <merge base with the default branch>..<after> when
# <before> was force-pushed away, or the pushed head alone for a new branch;
# other events scan the working tree only. full scans the whole history; none
# the working tree only.
#
# Usage: gitleaks.sh range | scan
#
# Reads:  OSW_WORKING_DIRECTORY, OSW_EXCLUDE_PATHS, OSW_HISTORY, OSW_EVENT_NAME,
#         OSW_EVENT_PATH, OSW_DEFAULT_BRANCH, RUNNER_TEMP.
# Writes: range: one line, "none", "full" or the --log-opts value;
#         scan: outputs document, native; notices.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/paths.sh
source "$lib/paths.sh"

wd=$(osw_path_normalise "${OSW_WORKING_DIRECTORY:-.}")
history=${OSW_HISTORY:-changes}
event=${OSW_EVENT_NAME:-}
event_path=${OSW_EVENT_PATH:-}
dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/gitleaks"
zero=0000000000000000000000000000000000000000
range=none

event_field() { [[ -f $event_path ]] && jq -r "$1 // empty" "$event_path" || true; }
has_commit() { [[ -n $1 ]] && git cat-file -e "$1^{commit}" 2>/dev/null; }
pathspec() { if [[ $wd == . ]]; then printf ''; else printf ' -- %s' "$wd"; fi; }

# compute_range: sets range to "none", "full" or the --log-opts value of the history scan.
compute_range() {
  case $history in
    none)
      range=none
      return
      ;;
    full)
      range=full
      return
      ;;
  esac
  case $event in
    pull_request | pull_request_target)
      local base head number
      base=$(event_field '.pull_request.base.sha')
      head=$(event_field '.pull_request.head.sha')
      number=$(event_field '.pull_request.number')
      if ! has_commit "$head"; then
        if [[ -n $number ]] && git fetch --no-tags --quiet origin "pull/$number/head" >/dev/null 2>&1 && has_commit "$head"; then
          :
        else
          osw_notice "The pull request head ${head:0:7} could not be fetched, so gitleaks scanned the whole history instead of the pull request's commits."
          range=full
          return
        fi
      fi
      range="$base..$head$(pathspec)"
      ;;
    push)
      local before after base_branch merge_base
      before=$(event_field '.before')
      after=$(event_field '.after')
      [[ -n $after ]] || after=$(git rev-parse HEAD)
      if [[ -z $before || $before == "$zero" ]]; then
        osw_summary "gitleaks scanned the pushed head commit only, because the push created the branch."
        range="-1 $after$(pathspec)"
      elif has_commit "$before"; then
        range="$before..$after$(pathspec)"
      else
        base_branch=${OSW_DEFAULT_BRANCH:-main}
        merge_base=$(git merge-base "$after" "origin/$base_branch" 2>/dev/null || git merge-base "$after" "$base_branch" 2>/dev/null || true)
        if [[ -n $merge_base ]]; then
          osw_notice "The push's previous commit ${before:0:7} is not in the history (it was force-pushed away), so gitleaks scanned $merge_base..$after."
          range="$merge_base..$after$(pathspec)"
        else
          osw_notice "The push's previous commit ${before:0:7} is not in the history and there is no merge base with $base_branch, so gitleaks scanned the pushed head $after only."
          range="-1 $after$(pathspec)"
        fi
      fi
      ;;
    *) range=none ;;
  esac
}

# write_config <file>: extends the caller's .gitleaks.toml (in working-directory)
# or gitleaks' defaults, and allowlists every exclude-paths entry.
write_config() {
  local file=$1 entry
  {
    if [[ -f $wd/.gitleaks.toml ]]; then
      printf '[extend]\npath = "%s"\n' "$(cd "$wd" && pwd)/.gitleaks.toml"
    else
      printf '[extend]\nuseDefault = true\n'
    fi
    printf '\n[[allowlists]]\ndescription = "exclude-paths of oss-security-workflows"\npaths = [\n'
    while IFS= read -r entry; do
      [[ -n $entry ]] || continue
      printf "  '''^%s(/|\$)''',\n" "$(sed -E 's/[][\.+*?^$(){}|]/\\&/g' <<<"$entry")"
    done < <(osw_exclude_paths "${OSW_EXCLUDE_PATHS:-}")
    printf ']\n'
  } >"$file"
}

cmd_scan() {
  rm -rf "$dir"
  mkdir -p "$dir"
  [[ -d $wd ]] || osw_die "working-directory $wd does not exist in the repository." "Security: working-directory"
  write_config "$dir/config.toml"
  local -a common=(--config "$dir/config.toml" --redact --exit-code 0 --no-banner --report-format json --log-level warn)
  gitleaks dir "$wd" "${common[@]}" --report-path "$dir/tree.json" || osw_die "gitleaks could not scan the working tree."
  compute_range
  printf '[]\n' >"$dir/history.json"
  case $range in
    none) ;;
    full)
      if [[ $wd == . ]]; then
        gitleaks git . "${common[@]}" --report-path "$dir/history.json" || osw_die "gitleaks could not scan the history."
      else
        gitleaks git . "${common[@]}" --log-opts="--all -- $wd" --report-path "$dir/history.json" || osw_die "gitleaks could not scan the history."
      fi
      ;;
    *)
      gitleaks git . "${common[@]}" --log-opts="$range" --report-path "$dir/history.json" || osw_die "gitleaks could not scan the commits $range."
      ;;
  esac
  # Merge: one finding per file, start line and rule; the history finding wins.
  jq -s '(.[1] // []) as $history | (.[0] // []) as $tree
    | ($history | map({key: "\(.File)\u0000\(.StartLine)\u0000\(.RuleID)"}) | map(.key)) as $keys
    | $history + [$tree[] | select(("\(.File)\u0000\(.StartLine)\u0000\(.RuleID)") as $k | $keys | index($k) | not)]
    | unique_by(.File, .StartLine, .RuleID, .Fingerprint)' "$dir/tree.json" "$dir/history.json" >"$dir/native.json"
  local version
  version=$(gitleaks version 2>/dev/null | head -n1 | tr -d 'v')
  jq --arg version "${version:-unknown}" --arg ref "$wd" -f "$script_dir/normalise.jq" "$dir/native.json" >"$dir/document.json"
  osw_summary "gitleaks scanned the working tree of \`$wd\`$(case $range in none) echo "" ;; full) echo " and the whole history" ;; *) echo " and the commits \`$range\`" ;; esac)."
  osw_output document "$dir/document.json"
  osw_output native "$dir/native.json"
}

case ${1:-scan} in
  range)
    compute_range
    echo "$range"
    ;;
  scan) cmd_scan ;;
  *) osw_die "usage: gitleaks.sh range | scan" ;;
esac
