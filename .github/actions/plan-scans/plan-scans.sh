#!/usr/bin/env bash
# The Plan job: validates every input before any scan starts, reporting every
# problem in one run, then decides which scan jobs run and why the others skip.
# runs-on is not validated: Plan runs on the same expression, so a malformed
# value fails at job set-up before this script runs.
#
# Reads:  OSW_INPUTS (toJSON(inputs)), OSW_EVENT_NAME, OSW_REPOSITORY,
#         GH_TOKEN (visibility and detected licence, through one gh api call),
#         OSW_TODAY (exclusion dates).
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
gated_scans=(sca licences sast secrets iac workflow-lint container-scan dependency-review scorecard osv-scanner codeql trufflehog zap)
scan_jobs=(sca sast secrets iac workflow-lint container-scan dependency-review scorecard osv-scanner codeql trufflehog zap attest-sbom)
# The optional jobs, each behind its own input of the same name (off by default).
optional_jobs=(osv-scanner codeql trufflehog zap attest-sbom)

# CodeQL languages: those whose extraction runs no repository tooling, and the
# reasons the others are rejected (design D6).
codeql_languages=(actions c-cpp javascript-typescript python ruby)
declare -A codeql_rejected=(
  ["csharp"]="runs repository build tooling (Gradle or Maven, dotnet restore or build.rs), which this workflow does not run"
  ["java-kotlin"]="runs repository build tooling (Gradle or Maven, dotnet restore or build.rs), which this workflow does not run"
  ["rust"]="runs repository build tooling (Gradle or Maven, dotnet restore or build.rs), which this workflow does not run"
  ["go"]="needs a build, which this workflow does not run"
  ["swift"]="needs a build, which this workflow does not run"
)

# The fixed skip reasons; docs/REPORTING.md lists each word for word.
reason_turned_off() { printf 'turned off (%s: false)' "$1"; }
REASON_MERGE_QUEUE='skipped in the merge queue: the pull request was already scanned (set scan-in-merge-queue to scan here)'
REASON_PULL_REQUEST='runs only on pull_request events'
REASON_NO_IMAGE='not requested (no image or image-artifact)'
REASON_PUBLIC='runs only on public repositories'
REASON_OUTSIDE_PR='runs only outside pull requests and the merge queue'
REASON_ATTEST_EVENTS='runs only on push, release, schedule and workflow_dispatch events'

errors=0
problem() { # problem <input> <message>
  osw_error "$2" "Security: $1"
  errors=$((errors + 1))
}

input() { jq -r --arg k "$1" 'if has($k) and .[$k] != null then .[$k] | tostring else "" end' <<<"$inputs"; }
has_input() { jq -e --arg k "$1" 'has($k)' <<<"$inputs" >/dev/null; }
flag() { [[ $(input "$1") == true ]]; }

# in_range <input> <low> <high>: a whole number from low to high, or a problem.
in_range() {
  local value
  has_input "$1" || return 0
  value=$(input "$1")
  if [[ ! $value =~ ^[0-9]+$ ]] || ((value < $2 || value > $3)); then
    problem "$1" "$1 must be a whole number from $2 to $3; got \"$value\"."
    return 1
  fi
}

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

validate_osv_codeql_trufflehog() {
  local raw entry listed=" " suite results config
  raw=$(input codeql-languages)
  while IFS= read -r entry; do
    if [[ -n ${codeql_rejected[$entry]:-} ]]; then
      problem codeql-languages "codeql-languages lists $entry, whose CodeQL extraction ${codeql_rejected[$entry]}; accepted languages are ${codeql_languages[*]}."
    elif [[ " ${codeql_languages[*]} " != *" $entry "* ]]; then
      problem codeql-languages "codeql-languages lists \"$entry\", which is not a CodeQL language this workflow analyses; accepted languages are ${codeql_languages[*]}."
    elif [[ $listed == *" $entry "* ]]; then
      problem codeql-languages "codeql-languages lists $entry twice; list each language once."
    fi
    listed+="$entry "
  done < <(osw_split_paths "$raw")
  suite=$(input codeql-query-suite)
  case $suite in
    "" | default | security-extended | security-and-quality) ;;
    *) problem codeql-query-suite "codeql-query-suite must be default, security-extended or security-and-quality; got \"$suite\"." ;;
  esac
  results=$(input trufflehog-results)
  case $results in
    "" | verified | verified,unknown) ;;
    *) problem trufflehog-results "trufflehog-results must be verified or verified,unknown (unverified matches are never reported); got \"$results\"." ;;
  esac
  config=$(input trufflehog-config)
  [[ -z $config ]] || validate_path trufflehog-config "$config"
}

# The ZAP time budget: the active scan cap, plus 10 minutes for the image
# pulls, the default 90-second readiness wait, both passive-scan waits (at
# most 5 and 2 minutes in plan.template.yaml) and the reports, plus any
# readiness wait above 90 seconds in whole minutes, must fit in the job.
validate_zap() {
  local path line number=0 name timeout max ready=90 extra
  in_range zap-target-port 1 65535 || true
  if in_range zap-ready-timeout-seconds 10 600 && [[ $(input zap-ready-timeout-seconds) =~ ^[0-9]+$ ]]; then
    ready=$(input zap-ready-timeout-seconds)
  fi
  extra=$((ready > 90 ? (ready - 90 + 59) / 60 : 0))
  if in_range zap-max-minutes 1 60 && flag zap; then
    max=$(input zap-max-minutes)
    timeout=$(input timeout-minutes)
    if [[ $max =~ ^[0-9]+$ && $timeout =~ ^[0-9]+$ ]] && ((max + 10 + extra > timeout)); then
      if ((extra > 0)); then
        problem zap-max-minutes "zap-max-minutes ($max) plus 10 minutes for start-up, passive scanning and reports, plus $extra for zap-ready-timeout-seconds ($ready) above 90 seconds, must fit in timeout-minutes ($timeout); lower zap-max-minutes or zap-ready-timeout-seconds, or raise timeout-minutes."
      else
        problem zap-max-minutes "zap-max-minutes ($max) plus 10 minutes for start-up, passive scanning and reports must fit in timeout-minutes ($timeout); lower zap-max-minutes or raise timeout-minutes."
      fi
    fi
  fi
  if has_input zap-openapi-path; then
    path=$(input zap-openapi-path)
    [[ $path =~ ^/[A-Za-z0-9._~/-]*$ ]] || problem zap-openapi-path "zap-openapi-path must be a URL path starting with /, using letters, digits and . _ ~ / -; got \"$path\"."
  fi
  while IFS= read -r line || [[ -n $line ]]; do
    number=$((number + 1))
    line=${line%$'\r'}
    [[ -z $(osw_trim "$line") || $(osw_trim "$line") == '#'* ]] && continue
    if [[ ! $line =~ ^[A-Za-z_][A-Za-z0-9_]*=.*$ ]]; then
      problem zap-container-env "zap-container-env line $number is not a NAME=value pair; use one NAME=value per line, for example AUTH_ENABLED=false."
      continue
    fi
    name=${line%%=*}
    case $name in
      GITHUB_* | RUNNER_* | ACTIONS_*) problem zap-container-env "zap-container-env line $number sets $name; names starting GITHUB_, RUNNER_ or ACTIONS_ are reserved for the runner and never reach the container." ;;
    esac
  done <<<"$(input zap-container-env)"
  if flag zap && [[ -z $(input image) && -z $(input image-artifact) ]]; then
    problem zap "zap needs the image to run: set image or image-artifact."
  fi
}

validate_attestation() {
  flag attest-sbom || return 0
  if [[ -n $(input image-artifact) ]]; then
    problem attest-sbom "attest-sbom needs a registry image with a digest, but image-artifact is set: an attestation needs a registry image with a digest. Attest in a second call after the push, with image set to <repository>@sha256:<digest> (see docs/OPTIONAL_SCANNERS.md)."
  elif [[ -z $(input image) ]]; then
    problem attest-sbom "attest-sbom needs a registry image with a digest: set image to image@sha256:<digest>."
  elif [[ $(input image) != *@sha256:* ]]; then
    problem attest-sbom "attest-sbom needs image with a digest, image@sha256:<digest>, so the attestation names exactly what you pushed; image \"$(input image)\" has none."
  fi
}

# validate_codeql_licence <visibility> <spdx id>: the CodeQL terms allow CI use
# only on open-source codebases hosted on GitHub.com (design D7).
validate_codeql_licence() {
  local visibility=$1 licence=$2
  flag codeql && [[ $visibility == public ]] || return 0
  if [[ -z $licence ]] || ! grep -qxF -- "$licence" "$script_dir/osi-licences.txt"; then
    problem codeql "codeql: the GitHub CodeQL terms allow CI use only on open-source codebases hosted on GitHub.com, and the detected licence of this repository is ${licence:-none}, which is not one of the OSI-approved licences GitHub detects (see docs/OPTIONAL_SCANNERS.md). Add an OSI-approved LICENSE or set codeql to false."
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

# repository_metadata: "<visibility>\t<detected licence SPDX ID>" from one call.
repository_metadata() {
  local metadata=""
  if [[ -n $repository ]]; then
    metadata=$(gh api "repos/$repository" --jq '[.visibility // "", (.license.spdx_id // "")] | @tsv' 2>/dev/null || true)
  fi
  printf '%s' "$metadata"
}

plan() {
  local visibility=$1 job reason
  local -A reasons=()

  flag sca || flag licences || reasons[sca]=$(reason_turned_off "sca, licences")
  local toggle
  for toggle in sast secrets iac workflow-lint dependency-review scorecard "${optional_jobs[@]}"; do
    flag "$toggle" || reasons[$toggle]=$(reason_turned_off "$toggle")
  done
  # An attestation signs rather than scans, so scan-in-merge-queue never applies
  # to it. It runs only on the events that build what a maintainer let in:
  # never for a pull request (pull_request_review and the like included), in
  # the merge queue, or on events such as workflow_run and issue_comment that
  # unreviewed changes can trigger.
  if [[ -z ${reasons["attest-sbom"]:-} ]]; then
    case $event in
      pull_request* | merge_group) reasons["attest-sbom"]=$REASON_OUTSIDE_PR ;;
      push | release | schedule | workflow_dispatch) ;;
      *) reasons["attest-sbom"]=$REASON_ATTEST_EVENTS ;;
    esac
  fi
  if [[ $event == merge_group ]] && ! flag scan-in-merge-queue; then
    for job in "${scan_jobs[@]}"; do [[ -n ${reasons[$job]:-} ]] || reasons[$job]=$REASON_MERGE_QUEUE; done
  fi
  [[ -n ${reasons["container-scan"]:-} || -n $(input image) || -n $(input image-artifact) ]] || reasons["container-scan"]=$REASON_NO_IMAGE
  [[ -n ${reasons["dependency-review"]:-} || $event == pull_request || $event == pull_request_target ]] || reasons["dependency-review"]=$REASON_PULL_REQUEST
  [[ -n ${reasons[scorecard]:-} || $visibility == public ]] || reasons[scorecard]=$REASON_PUBLIC
  [[ -n ${reasons[codeql]:-} || $visibility == public ]] || reasons[codeql]=$REASON_PUBLIC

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
validate_osv_codeql_trufflehog
validate_zap
validate_attestation
sanitise_slug
IFS=$'\t' read -r visibility licence <<<"$(repository_metadata)" || true
visibility=${visibility:-unknown}
validate_codeql_licence "$visibility" "${licence:-}"
if [[ $errors -gt 0 ]]; then
  echo "Plan found $errors invalid input value(s); no scan runs until they are fixed." >&2
  exit 1
fi

osw_output artifact-slug "$slug"
osw_output_multiline exclude-paths "$(osw_exclude_paths "$(input exclude-paths)")"
osw_output image-ref "$image_ref"
osw_output visibility "$visibility"
plan "$visibility"
