# shellcheck shell=bash
# shellcheck disable=SC2034 # the OSW_RANGE_* variables are read by the scripts that source this file
# The commits a change adds, shared by the two secret scanners (gitleaks and
# TruffleHog) so both read the same commits for the same secrets-history and
# event. Source it after common.sh; it defines functions only.
#
# Ranges (secrets-history: changes):
#   pull_request, pull_request_target  base..head. When the head is missing, as
#       for a fork on pull_request_target, it is fetched into the private ref
#       refs/osw/pull/<number>/head without a checkout (TruffleHog scans a clone
#       that carries refs only); if that fails, the whole history, with a notice.
#   push    before..after; the pushed head alone for a new branch (all-zero
#           before); <merge base with the default branch>..after when before
#           was force-pushed away, or the pushed head alone without a merge base.
#   other events  none (the scanners read the working tree only).
# full is the whole history; none is none.
#
# Reads:  git in the current directory.
# Writes: OSW_RANGE_MODE (none, full, range or head), OSW_RANGE_BASE (range:
#         the base commit; head: the head's parent, empty for a root commit),
#         OSW_RANGE_HEAD (range and head: the head commit), every commit a full
#         hash; notices and summary lines naming the tool.

OSW_ZERO_SHA=0000000000000000000000000000000000000000

osw__has_commit() { [[ -n $1 ]] && git cat-file -e "$1^{commit}" 2>/dev/null; }
osw__full_hash() { git rev-parse --verify --quiet "$1^{commit}" 2>/dev/null || printf '%s' "$1"; }
osw__event_field() { [[ -f $2 ]] && jq -r "$1 // empty" "$2" || true; }

# osw__range_head <commit>: head mode for one commit, with its parent as base.
osw__range_head() {
  OSW_RANGE_MODE="head"
  OSW_RANGE_HEAD=$(osw__full_hash "$1")
  OSW_RANGE_BASE=$(git rev-parse --verify --quiet "$OSW_RANGE_HEAD^" 2>/dev/null || true)
}

# osw_history_range <history> <event name> <event path> <default branch> <tool>
osw_history_range() {
  local history=$1 event=$2 event_path=$3 default_branch=${4:-main} tool=$5
  OSW_RANGE_MODE=none
  OSW_RANGE_BASE=""
  OSW_RANGE_HEAD=""
  case $history in
    none) return 0 ;;
    full)
      OSW_RANGE_MODE=full
      return 0
      ;;
  esac
  case $event in
    pull_request | pull_request_target)
      local base head number
      base=$(osw__event_field '.pull_request.base.sha' "$event_path")
      head=$(osw__event_field '.pull_request.head.sha' "$event_path")
      number=$(osw__event_field '.pull_request.number' "$event_path")
      if ! osw__has_commit "$head"; then
        if [[ -n $number ]] && git fetch --no-tags --quiet origin "+pull/$number/head:refs/osw/pull/$number/head" >/dev/null 2>&1 && osw__has_commit "$head"; then
          :
        else
          osw_notice "The pull request head ${head:0:7} could not be fetched, so $tool scanned the whole history instead of the pull request's commits."
          OSW_RANGE_MODE=full
          return 0
        fi
      fi
      OSW_RANGE_MODE=range
      OSW_RANGE_BASE=$(osw__full_hash "$base")
      OSW_RANGE_HEAD=$(osw__full_hash "$head")
      ;;
    push)
      local before after merge_base
      before=$(osw__event_field '.before' "$event_path")
      after=$(osw__event_field '.after' "$event_path")
      [[ -n $after ]] || after=$(git rev-parse HEAD)
      if [[ -z $before || $before == "$OSW_ZERO_SHA" ]]; then
        osw_summary "$tool scanned the pushed head commit only, because the push created the branch."
        osw__range_head "$after"
      elif osw__has_commit "$before"; then
        OSW_RANGE_MODE=range
        OSW_RANGE_BASE=$(osw__full_hash "$before")
        OSW_RANGE_HEAD=$(osw__full_hash "$after")
      else
        merge_base=$(git merge-base "$after" "origin/$default_branch" 2>/dev/null || git merge-base "$after" "$default_branch" 2>/dev/null || true)
        if [[ -n $merge_base ]]; then
          osw_notice "The push's previous commit ${before:0:7} is not in the history (it was force-pushed away), so $tool scanned $merge_base..$after."
          OSW_RANGE_MODE=range
          OSW_RANGE_BASE=$merge_base
          OSW_RANGE_HEAD=$(osw__full_hash "$after")
        else
          osw_notice "The push's previous commit ${before:0:7} is not in the history and there is no merge base with $default_branch, so $tool scanned the pushed head $after only."
          osw__range_head "$after"
        fi
      fi
      ;;
    *) OSW_RANGE_MODE=none ;;
  esac
  return 0
}
