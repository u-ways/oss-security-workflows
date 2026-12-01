#!/usr/bin/env bash
# Turns the shared secrets range (lib/history-range.sh) into TruffleHog source
# arguments, so TruffleHog reads the same commits as gitleaks. TruffleHog
# resolves --since-commit and --branch with go-git, which does not understand
# <sha>^, so every commit is a full hash and parents come from git rev-parse.
# Unlike gitleaks, TruffleHog does not also scan the working tree under
# changes: every candidate it finds is sent to its issuer for verification.
#
#   none, or changes on another event   filesystem <working-directory>
#   full                                git file://<workspace> --branch <HEAD>
#   range (pull request, push)          git … --since-commit <merge base> --branch <head>
#   head (a new branch)                 git … --since-commit <parent> --branch <head>,
#                                       or the head's whole history for a root commit
#
# It also writes the path filters: an --include-paths file for a
# working-directory other than ".", and an --exclude-paths file with ^.git and
# every exclude-paths prefix, each as an anchored, escaped regular expression.
#
# Usage: range.sh <output dir>
#
# Reads:  OSW_HISTORY, OSW_EVENT_NAME, OSW_EVENT_PATH, OSW_DEFAULT_BRANCH,
#         OSW_WORKING_DIRECTORY, OSW_EXCLUDE_PATHS; git in the current directory.
# Writes: <dir>/source.args (one argument per line), <dir>/exclude-paths.txt,
#         <dir>/include-paths.txt (when needed); notices and summary lines.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/paths.sh
source "$lib/paths.sh"
# shellcheck source=SCRIPTDIR/../lib/history-range.sh
source "$lib/history-range.sh"

out=${1:?usage: range.sh <output dir>}
mkdir -p "$out"
wd=$(osw_path_normalise "${OSW_WORKING_DIRECTORY:-.}")

escape() { sed -E 's/[][\.+*?^$(){}|]/\\&/g' <<<"$1"; }

{
  printf '%s\n' '^\.git(/|$)'
  while IFS= read -r entry; do
    [[ -n $entry ]] && printf '^%s(/|$)\n' "$(escape "$entry")"
  done < <(osw_exclude_paths "${OSW_EXCLUDE_PATHS:-}")
} >"$out/exclude-paths.txt"
rm -f "$out/include-paths.txt"
[[ $wd == . ]] || printf '^%s/\n' "$(escape "$wd")" >"$out/include-paths.txt"

osw_history_range "${OSW_HISTORY:-changes}" "${OSW_EVENT_NAME:-}" "${OSW_EVENT_PATH:-}" "${OSW_DEFAULT_BRANCH:-main}" TruffleHog

args=()
git_source() {
  args=(git "file://$PWD")
  [[ ! -f $out/include-paths.txt ]] || args+=(--include-paths "$out/include-paths.txt")
}
case $OSW_RANGE_MODE in
  none)
    args=(filesystem "$wd")
    ;;
  full)
    git_source
    args+=(--branch "$(git rev-parse HEAD)")
    ;;
  range)
    git_source
    since=$(git merge-base "$OSW_RANGE_BASE" "$OSW_RANGE_HEAD" 2>/dev/null || printf '%s' "$OSW_RANGE_BASE")
    args+=(--since-commit "$since" --branch "$OSW_RANGE_HEAD")
    ;;
  head)
    git_source
    if [[ -n $OSW_RANGE_BASE ]]; then
      args+=(--since-commit "$OSW_RANGE_BASE" --branch "$OSW_RANGE_HEAD")
    else
      osw_summary "TruffleHog scanned the whole history of the pushed root commit ${OSW_RANGE_HEAD:0:7}."
      args+=(--branch "$OSW_RANGE_HEAD")
    fi
    ;;
esac
args+=(--exclude-paths "$out/exclude-paths.txt")
printf '%s\n' "${args[@]}" >"$out/source.args"
