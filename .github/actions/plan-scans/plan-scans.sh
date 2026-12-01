#!/usr/bin/env bash
# The Plan job: validates every input before any scan starts, reporting every
# problem in one run, then decides which scan jobs run and why the others skip.
# runs-on is not validated: Plan runs on the same expression, so a malformed
# value fails at job set-up before this script runs.
#
# Reads:  OSW_INPUTS (toJSON(inputs)), OSW_EVENT_NAME, OSW_REPOSITORY,
#         GH_TOKEN (visibility, through gh api), OSW_TODAY (exclusion dates).
# Writes: outputs run, reasons, artifact-slug, exclude-paths, image-ref and
#         visibility; ::error annotations titled "Security: <input>"; notices.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/paths.sh
source "$lib/paths.sh"
# shellcheck source=SCRIPTDIR/../lib/exclusions.sh
source "$lib/exclusions.sh"
# shellcheck source=SCRIPTDIR/../lib/image.sh
source "$lib/image.sh"

inputs=${OSW_INPUTS:-'{}'}
event=${OSW_EVENT_NAME:-}
repository=${OSW_REPOSITORY:-}

# The scans with a gate and exclusions, and the scan jobs Plan decides on.
gated_scans=(sca licences sast secrets iac workflow-lint container-scan dependency-review scorecard)
scan_jobs=(sca sast secrets iac workflow-lint container-scan dependency-review scorecard)

# The fixed skip reasons; docs/REPORTING.md lists each word for word.
reason_turned_off() { printf 'turned off (%s: false)' "$1"; }
REASON_MERGE_QUEUE='skipped in the merge queue: the pull request was already scanned (set scan-in-merge-queue to scan here)'
REASON_PULL_REQUEST='runs only on pull_request events'
REASON_NO_IMAGE='not requested (no image or image-artifact)'
REASON_PUBLIC='runs only on public repositories'

errors=0
problem() { # problem <input> <message>
  osw_error "$2" "Security: $1"
  errors=$((errors + 1))
}

input() { jq -r --arg k "$1" 'if has($k) and .[$k] != null then .[$k] | tostring else "" end' <<<"$inputs"; }
flag() { [[ $(input "$1") == true ]]; }

validate_gates() {
  local scan message
  for scan in "${gated_scans[@]}"; do
    message=$(jq -rn -L "$lib" --arg input "$scan-fail-on" --arg value "$(input "$scan-fail-on")" \
      'include "gate"; $value | gate_problem($input) // ""')
    [[ -z $message ]] || problem "$scan-fail-on" "$message"
  done
}

validate_exclusions() {
  local scan line
  for scan in "${gated_scans[@]}"; do
    while IFS= read -r line; do
      [[ -n $line ]] && problem "$scan-exclusions" "$line"
    done < <(osw_exclusions_check "$scan-exclusions" "$(input "$scan-exclusions")" || true)
  done
}

validate_path() { # validate_path <input> <value>
  local why
  why=$(osw_path_problem "$2")
  [[ -z $why ]] || problem "$1" "$1 \"$2\" $why. Path inputs are relative to the repository root, for example services/api."
}

validate_paths() {
  local entry
  validate_path working-directory "$(input working-directory)"
  validate_path workflow-lint-root "$(input workflow-lint-root)"
  [[ -z $(input licences-policy) ]] || validate_path licences-policy "$(input licences-policy)"
  while IFS= read -r entry; do
    validate_path exclude-paths "$entry"
  done < <(osw_split_paths "$(input exclude-paths)")
  while IFS= read -r entry; do
    if [[ $entry =~ ^(auto|[prs]/.*)$ || $entry == *://* || $entry == git+* ]]; then
      problem sast-rules "sast-rules entry \"$entry\" is a registry rule or URL; rule entries must be paths in the repository, so scans never depend on rules of unknown licence."
    else
      validate_path sast-rules "$entry"
    fi
  done < <(osw_split_paths "$(input sast-rules)")
  if flag sast && [[ $(input sast-default-rules) == false && -z $(osw_split_paths "$(input sast-rules)") ]]; then
    problem sast-rules "SAST would run without rules: sast-default-rules is false and sast-rules is empty. Set sast-rules, turn sast-default-rules back on, or set sast to false."
  fi
}

validate_other() {
  local days history image artifact normalised
  days=$(input artifact-retention-days)
  if [[ ! $days =~ ^[0-9]+$ ]] || ((days < 1 || days > 90)); then
    problem artifact-retention-days "artifact-retention-days must be a whole number of days from 1 to 90; got \"$days\"."
  fi
  history=$(input secrets-history)
  case $history in
    changes | full | none) ;;
    *) problem secrets-history "secrets-history must be changes, full or none; got \"$history\"." ;;
  esac
  image=$(input image)
  artifact=$(input image-artifact)
  if [[ -n $image ]]; then
    if normalised=$(osw_image_normalise "$image"); then
      [[ $normalised == "$image" ]] || osw_notice "image \"$image\" was normalised to \"$normalised\" (repository names are lower-case)." "Security: image"
      image_ref=$normalised
    else
      problem image "image \"$image\" $normalised."
    fi
  fi
  if [[ -n $artifact && ! $artifact =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    problem image-artifact "image-artifact \"$artifact\" must be the name of an artifact from this run, using letters, digits and . _ -."
  fi
  if [[ -n $artifact && $image == *@* ]]; then
    problem image "image and image-artifact conflict: with image-artifact, image names a tag inside the tar and must not carry a digest."
  fi
}

sanitise_slug() {
  local raw
  raw=$(input artifact-slug)
  slug=$(osw_slug "$raw")
  if [[ -n $raw && -z $slug ]]; then
    problem artifact-slug "artifact-slug \"$raw\" has no letters or digits left after sanitising; use letters, digits and . _ -."
  elif [[ $slug != "$raw" ]]; then
    osw_notice "artifact-slug \"$raw\" was sanitised to \"$slug\"." "Security: artifact-slug"
  fi
}

repository_visibility() {
  local visibility=""
  if [[ -n $repository ]]; then
    visibility=$(gh api "repos/$repository" --jq '.visibility' 2>/dev/null || true)
  fi
  printf '%s' "${visibility:-unknown}"
}

plan() {
  local visibility=$1 job reason
  local -A reasons=()

  flag sca || flag licences || reasons[sca]=$(reason_turned_off "sca, licences")
  local toggle
  for toggle in sast secrets iac workflow-lint dependency-review scorecard; do
    flag "$toggle" || reasons[$toggle]=$(reason_turned_off "$toggle")
  done
  if [[ $event == merge_group ]] && ! flag scan-in-merge-queue; then
    for job in "${scan_jobs[@]}"; do [[ -n ${reasons[$job]:-} ]] || reasons[$job]=$REASON_MERGE_QUEUE; done
  fi
  [[ -n ${reasons["container-scan"]:-} || -n $(input image) || -n $(input image-artifact) ]] || reasons["container-scan"]=$REASON_NO_IMAGE
  [[ -n ${reasons["dependency-review"]:-} || $event == pull_request || $event == pull_request_target ]] || reasons["dependency-review"]=$REASON_PULL_REQUEST
  [[ -n ${reasons[scorecard]:-} || $visibility == public ]] || reasons[scorecard]=$REASON_PUBLIC

  local run_json='{}' reasons_json='{}'
  for job in "${scan_jobs[@]}"; do
    reason=${reasons[$job]:-}
    if [[ -n $reason ]]; then
      run_json=$(jq -c --arg j "$job" '. + {($j): false}' <<<"$run_json")
      reasons_json=$(jq -c --arg j "$job" --arg r "$reason" '. + {($j): $r}' <<<"$reasons_json")
    else
      run_json=$(jq -c --arg j "$job" '. + {($j): true}' <<<"$run_json")
    fi
  done
  osw_output run "$run_json"
  osw_output reasons "$reasons_json"
  {
    echo "| Scan job | Runs | Reason |"
    echo "|---|---|---|"
    for job in "${scan_jobs[@]}"; do echo "| $job | $(jq -r --arg j "$job" '.[$j]' <<<"$run_json") | ${reasons[$job]:-} |"; done
  } | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
}

slug=""
image_ref=""
validate_gates
validate_exclusions
validate_paths
validate_other
sanitise_slug
if [[ $errors -gt 0 ]]; then
  echo "Plan found $errors invalid input value(s); no scan runs until they are fixed." >&2
  exit 1
fi

visibility=$(repository_visibility)
osw_output artifact-slug "$slug"
osw_output_multiline exclude-paths "$(osw_exclude_paths "$(input exclude-paths)")"
osw_output image-ref "$image_ref"
osw_output visibility "$visibility"
plan "$visibility"
