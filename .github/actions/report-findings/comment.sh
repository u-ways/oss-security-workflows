#!/usr/bin/env bash
# Upserts one sticky pull request comment per tool. The comment's first line is
# the marker; only a bot-authored comment with that first line is updated. A
# comment is created only when there are active findings; an existing one is
# updated to say the latest run found none. Failures, such as the 403 a fork's
# read-only token gets, only warn: comments never fail a scan.
#
# Usage: comment.sh <pr number> <marker> <body> <active findings> <tool>
#
# Reads:  GITHUB_REPOSITORY, GH_TOKEN (gh api).
# Writes: the comment; a warning annotation on failure.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$script_dir/../lib/common.sh"

pr=$1 marker=$2 body=$3 active=$4 tool=$5
repo=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}
payload=$(mktemp)
trap 'rm -f "$payload"' EXIT
jq -n --arg body "$body" '{body: $body}' >"$payload"

warn_failed() {
  local detail=$1
  if [[ $detail == *"HTTP 403"* || $detail == *"Resource not accessible by integration"* ]]; then
    osw_warn "Could not post the $tool comment (403): the token cannot write pull request comments, as for a pull request from a fork. The step summary holds the report."
  else
    osw_warn "Could not post the $tool comment: ${detail%%$'\n'*}"
  fi
}

if ! listing=$(gh api --paginate "repos/$repo/issues/$pr/comments?per_page=100" \
  --jq '.[] | select(.user.type == "Bot") | [(.id | tostring), (.body | split("\n")[0] | rtrimstr("\r"))] | join("\u001f")' 2>&1); then
  warn_failed "$listing"
  exit 0
fi

existing=""
while IFS=$'\x1f' read -r id first; do
  if [[ $first == "$marker" ]]; then
    existing=$id
    break
  fi
done <<<"$listing"

if [[ -n $existing ]]; then
  if ! out=$(gh api -X PATCH "repos/$repo/issues/comments/$existing" --input "$payload" 2>&1); then
    warn_failed "$out"
    exit 0
  fi
  echo "Updated the $tool comment on pull request #$pr."
elif [[ $active -gt 0 ]]; then
  if ! out=$(gh api -X POST "repos/$repo/issues/$pr/comments" --input "$payload" 2>&1); then
    warn_failed "$out"
    exit 0
  fi
  echo "Created the $tool comment on pull request #$pr."
else
  echo "No active $tool findings and no earlier comment: no comment posted."
fi
