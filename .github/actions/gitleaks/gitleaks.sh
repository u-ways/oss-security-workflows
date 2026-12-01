#!/usr/bin/env bash
# Secrets with the pinned gitleaks: the working tree with `gitleaks dir`, and the
# commits a change adds with `gitleaks git`, both with --redact. The two reports
# are merged by merge.jq, keeping the history finding because it names the
# commit: a tree finding of the same file and rule merges into it at the same
# line, or, when a later commit moved the line, with the same entropy, and its
# fingerprint becomes an alias.
#
# Exact commands (samples tests/samples/gitleaks/{tree,history}.native.json):
#   gitleaks dir tests/fixtures/secrets/planted --config <cfg> --redact --exit-code 0 --no-banner \
#     --report-format json --report-path <file>
#   gitleaks git . --config <cfg> --log-opts="<range> -- <working-directory>" --redact --exit-code 0 \
#     --no-banner --report-format json --report-path <file>
#
# History ranges (secrets-history: changes) come from lib/history-range.sh,
# which TruffleHog shares: pull_request and pull_request_target scan
# <base>..<head>, push <before>..<after> (or the merge base, or the pushed head
# alone), other events the working tree only. full scans the whole history; none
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
# shellcheck source=SCRIPTDIR/../lib/history-range.sh
source "$lib/history-range.sh"

wd=$(osw_path_normalise "${OSW_WORKING_DIRECTORY:-.}")
history=${OSW_HISTORY:-changes}
event=${OSW_EVENT_NAME:-}
event_path=${OSW_EVENT_PATH:-}
dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/gitleaks"
range=none

pathspec() { if [[ $wd == . ]]; then printf ''; else printf ' -- %s' "$wd"; fi; }

# compute_range: sets range to "none", "full" or the --log-opts value of the history scan.
compute_range() {
  osw_history_range "$history" "$event" "$event_path" "${OSW_DEFAULT_BRANCH:-main}" gitleaks
  case $OSW_RANGE_MODE in
    none | full) range=$OSW_RANGE_MODE ;;
    range) range="$OSW_RANGE_BASE..$OSW_RANGE_HEAD$(pathspec)" ;;
    head) range="-1 $OSW_RANGE_HEAD$(pathspec)" ;;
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
  # Merge: one finding per secret; the history finding wins.
  jq -s -f "$script_dir/merge.jq" "$dir/tree.json" "$dir/history.json" >"$dir/merged.json"
  jq '.findings' "$dir/merged.json" >"$dir/native.json"
  local version
  version=$(gitleaks version 2>/dev/null | head -n1 | tr -d 'v')
  jq --arg version "${version:-unknown}" --arg ref "$wd" --argjson aliases "$(jq -c '.aliases' "$dir/merged.json")" \
    -f "$script_dir/normalise.jq" "$dir/native.json" >"$dir/document.json"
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
