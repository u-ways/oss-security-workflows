#!/usr/bin/env bash
# Repository rulesets as code: every .github/rulesets/*.json, matched to the live
# ruleset by name.
#
# Usage: scripts/rulesets.sh plan | apply
#
#   plan   Print the difference between each file and the live ruleset; exit 1
#          on any drift or missing ruleset.
#   apply  Create or update each ruleset to match its file. Needs a token that
#          can administer the repository (GH_TOKEN, or the gh login).
#
# Reads:  OSW_REPOSITORY (default: the gh default repository), GH_TOKEN,
#         OSW_RULESETS_DIR (default: .github/rulesets).
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
dir=${OSW_RULESETS_DIR:-$repo_root/.github/rulesets}
repo=${OSW_REPOSITORY:-$(gh repo view --json nameWithOwner --jq .nameWithOwner)}

# canonical: the fields this repository manages, in a stable order.
canonical() {
  jq -S '{
    name, target, enforcement,
    conditions: {ref_name: {include: (.conditions.ref_name.include // [] | sort), exclude: (.conditions.ref_name.exclude // [] | sort)}},
    bypass_actors: ([.bypass_actors[]? | {actor_id, actor_type, bypass_mode}] | sort_by(.actor_type, .actor_id)),
    rules: ([.rules[]? | {type} + (if .parameters then {parameters: (.parameters
      | if .required_status_checks then .required_status_checks |= sort_by(.context) else . end
      | if .allowed_merge_methods then .allowed_merge_methods |= sort else . end)} else {} end)] | sort_by(.type))
  }'
}

live_id() { # live_id <name>
  gh api "repos/$repo/rulesets?per_page=100" --jq ".[] | select(.name == \"$1\") | .id" | head -n1
}

cmd_plan() {
  local file name id drift=0
  for file in "$dir"/*.json; do
    name=$(jq -r '.name' "$file")
    id=$(live_id "$name")
    if [[ -z $id ]]; then
      echo "+ $name: not on $repo yet; just apply-rulesets creates it"
      drift=1
      continue
    fi
    if diff -u --label "live: $name" --label "$(basename "$file")" \
      <(gh api "repos/$repo/rulesets/$id" | canonical) <(canonical <"$file"); then
      echo "= $name matches $(basename "$file")"
    else
      drift=1
    fi
  done
  return "$drift"
}

cmd_apply() {
  local file name id body
  for file in "$dir"/*.json; do
    name=$(jq -r '.name' "$file")
    id=$(live_id "$name")
    body=$(mktemp)
    jq '{name, target, enforcement, conditions, bypass_actors, rules}' "$file" >"$body"
    if [[ -z $id ]]; then
      gh api -X POST "repos/$repo/rulesets" --input "$body" --jq '"created \(.name) (\(.id))"'
    else
      gh api -X PUT "repos/$repo/rulesets/$id" --input "$body" --jq '"updated \(.name) (\(.id))"'
    fi
    rm -f "$body"
  done
}

case ${1:-} in
  plan) cmd_plan ;;
  apply) cmd_apply ;;
  *)
    echo "usage: scripts/rulesets.sh plan | apply" >&2
    exit 2
    ;;
esac
