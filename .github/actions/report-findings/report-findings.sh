#!/usr/bin/env bash
# The shared reporting pipeline for one tool run (D6).
#
# Usage: report-findings.sh prepare | check-uploads | publish | comment-body
#
#   prepare        Apply exclude-paths and the time-boxed exclusions, compute the
#                  counts and the gate, derive or mark the SARIF, register and
#                  stage the report artifacts.
#   check-uploads  After the uploads, list the run's artifacts with each name:
#                  another one from this attempt is a duplicate (recorded for
#                  enforce-gates), one from an earlier attempt or a failed upload
#                  warns once.
#   publish        Write the step summary, upsert the sticky pull request comment,
#                  warn about a failed Code Scanning upload and write the gate record.
#   comment-body   Print the sticky comment's body for the prepared document
#                  without posting it, whatever the event (the offline dry run
#                  the gate tests search for secret values).
#
# Reads:  OSW_TOOL, OSW_SCAN, OSW_DOCUMENT (pre-exclusion findings document),
#         OSW_NATIVE_REPORT, OSW_NATIVE_SARIF, OSW_SARIF_MODE (native|derived|none),
#         OSW_SARIF_CATEGORY_FROM_RUNS ("true": no category, each run's own),
#         OSW_EXCLUDE_PATHS (one per line), OSW_EXCLUSIONS (raw input),
#         OSW_EXCLUSIONS_SOURCES (JSON: exclusion ID to input name), OSW_FAIL_ON,
#         OSW_SLUG, OSW_UPLOAD_SARIF, OSW_POST_PR_COMMENT, OSW_TODAY,
#         OSW_JSON, OSW_SARIF, OSW_NATIVE with OSW_<KIND>_ID and OSW_<KIND>_OUTCOME
#         (check-uploads: each staged file, its artifact ID and upload outcome),
#         OSW_CODE_SCANNING_OUTCOME (publish), OSW_WORKFLOW_SHA, GH_TOKEN,
#         GITHUB_REPOSITORY, GITHUB_RUN_ID, GITHUB_RUN_ATTEMPT, GITHUB_SERVER_URL,
#         GITHUB_EVENT_NAME, GITHUB_EVENT_PATH, GITHUB_SHA, RUNNER_TEMP.
# Writes: prepare outputs json, counts (active findings per severity, with a
#         fixable breakdown), sarif, native, upload-sarif-file, category, dir;
#         $RUNNER_TEMP/osw/report/<name>/, $RUNNER_TEMP/osw/gates/<tool>.json,
#         the step summary, annotations.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/exclusions.sh
source "$lib/exclusions.sh"
# shellcheck source=SCRIPTDIR/artifacts.sh
source "$script_dir/artifacts.sh"

tool=${OSW_TOOL:?OSW_TOOL is required}
scan=${OSW_SCAN:?OSW_SCAN is required}
slug=${OSW_SLUG:-}
base="$tool.scan${slug:+.$slug}"
category="$tool${slug:+-$slug}"
# CodeQL writes one run per language, each with its own automationDetails.id.
[[ ${OSW_SARIF_CATEGORY_FROM_RUNS:-false} == true ]] && category=""
temp="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw"
dir="$temp/report/$base"
gate_input="$scan-fail-on"
exclusions_input="$scan-exclusions"

scan_label() {
  case $1 in
    sca) echo "SCA" ;;
    licences) echo "Licences" ;;
    sast) echo "SAST" ;;
    secrets) echo "Secrets" ;;
    iac) echo "IaC" ;;
    workflow-lint) echo "Workflow lint" ;;
    container-scan) echo "Container scan" ;;
    dependency-review) echo "Dependency review" ;;
    scorecard) echo "Scorecard" ;;
    osv-scanner) echo "OSV-Scanner" ;;
    codeql) echo "CodeQL" ;;
    trufflehog) echo "TruffleHog" ;;
    zap) echo "ZAP API scan" ;;
    *) echo "$1" ;;
  esac
}

prefixes_json() {
  printf '%s\n' "${OSW_EXCLUDE_PATHS:-}" | jq -Rsc 'split("\n") | map(select(length > 0))'
}

cmd_prepare() {
  local document=${OSW_DOCUMENT:?OSW_DOCUMENT is required} active today prefixes notes
  [[ -f $document ]] || osw_die "$tool produced no findings document at $document."
  rm -rf "$dir"
  mkdir -p "$dir/upload"
  today=$(osw_today)
  prefixes=$(prefixes_json)
  active=$(osw_exclusions_active "${OSW_EXCLUSIONS:-}")
  notes=$(osw_exclusions_expired "$exclusions_input" "${OSW_EXCLUSIONS:-}" "${OSW_EXCLUSIONS_SOURCES:-}" || true)
  if [[ -n $notes ]]; then
    while IFS= read -r note; do osw_notice "$note"; done <<<"$notes"
  fi

  jq -L "$lib" --argjson prefixes "$prefixes" --argjson active "$active" \
    --arg input "$gate_input" --arg fail_on "${OSW_FAIL_ON:-}" --arg today "$today" --arg slug "$slug" \
    --arg notes "$notes" \
    'include "findings"; .slug = $slug
      | .notes = ((.notes // []) + ($notes | split("\n") | map(select(length > 0))))
      | finalise($prefixes; $active; $input; $fail_on; $today)' "$document" >"$dir/$base.json"

  local problems
  problems=$(jq -r -L "$lib" 'include "findings"; schema_problems[]' "$dir/$base.json")
  [[ -z $problems ]] || osw_die "$tool produced an invalid findings document: ${problems//$'\n'/; }"

  local names=("$base.json") sarif="" native="" upload=""
  case ${OSW_SARIF_MODE:-none} in
    derived)
      jq -L "$lib" 'include "sarif"; to_sarif' "$dir/$base.json" >"$dir/$base.sarif"
      sarif="$dir/$base.sarif"
      ;;
    native)
      [[ -f ${OSW_NATIVE_SARIF:-} ]] || osw_die "$tool produced no SARIF report at ${OSW_NATIVE_SARIF:-<unset>}."
      jq -L "$lib" --argjson prefixes "$prefixes" --argjson active "$active" \
        'include "sarif"; mark_native($prefixes; $active)' "$OSW_NATIVE_SARIF" >"$dir/$base.sarif"
      sarif="$dir/$base.sarif"
      ;;
    none) ;;
    *) osw_die "Unknown SARIF mode ${OSW_SARIF_MODE}." ;;
  esac
  if [[ -n $sarif ]]; then
    names+=("$base.sarif")
    jq -L "$lib" 'include "sarif"; for_upload' "$sarif" >"$dir/upload/$base.sarif"
    upload="$dir/upload/$base.sarif"
  fi
  if [[ -n ${OSW_NATIVE_REPORT:-} ]]; then
    [[ -f $OSW_NATIVE_REPORT ]] || osw_die "$tool produced no native report at $OSW_NATIVE_REPORT."
    native=$(osw_artifact_stage "$OSW_NATIVE_REPORT" "$dir" "$base.native.json")
    names+=("$base.native.json")
  fi

  local name
  for name in "${names[@]}"; do osw_artifact_register "$name" || exit 1; done

  osw_output json "$dir/$base.json"
  osw_output counts "$(jq -c '
    def tally($f): {
      critical: ([$f[] | select(.severity == "CRITICAL")] | length),
      high: ([$f[] | select(.severity == "HIGH")] | length),
      medium: ([$f[] | select(.severity == "MEDIUM")] | length),
      low: ([$f[] | select(.severity == "LOW")] | length),
      unknown: ([$f[] | select(.severity == "UNKNOWN")] | length)};
    [.findings[] | select(.excluded == null)] as $active
    | tally($active) + {fixable: tally([$active[] | select(.fixable)])}' "$dir/$base.json")"
  osw_output sarif "$sarif"
  osw_output native "$native"
  osw_output upload-sarif-file "$upload"
  osw_output category "$category"
  osw_output dir "$dir"
}

cmd_check_uploads() {
  local uploads name id outcome status results=()
  uploads=$(jq -nc '[
    {name: env.OSW_JSON, id: env.OSW_JSON_ID, outcome: env.OSW_JSON_OUTCOME},
    {name: env.OSW_SARIF, id: env.OSW_SARIF_ID, outcome: env.OSW_SARIF_OUTCOME},
    {name: env.OSW_NATIVE, id: env.OSW_NATIVE_ID, outcome: env.OSW_NATIVE_OUTCOME}
  ] | map(select((.name // "") != "") | .name |= split("/")[-1])')
  while IFS=$'\x1f' read -r name id outcome; do
    [[ -n $name ]] || continue
    status=$(osw_artifact_check "$name" "$id" "$outcome")
    case $status in
      earlier) osw_warn "The run already holds an artifact named $name from an earlier attempt; this attempt uploaded another one." ;;
      upload-failed) osw_warn "The upload of the artifact $name failed; the step summary still shows every finding." ;;
      api-error) osw_warn "Could not list the run's artifacts to check $name for a duplicate name." ;;
    esac
    results+=("$(jq -nc --arg name "$name" --arg status "$status" '{name: $name, status: $status}')")
  done < <(jq -r '.[] | [.name, (.id // "" | tostring), (.outcome // "")] | join("\u001f")' <<<"$uploads")
  mkdir -p "$dir"
  if [[ ${#results[@]} -gt 0 ]]; then
    printf '%s\n' "${results[@]}" | jq -sc '.' >"$dir/uploads.json"
  else
    printf '[]\n' >"$dir/uploads.json"
  fi
}

# render_context: the render.jq context of this run as JSON.
render_context() {
  local head_sha run_url=""
  head_sha=${GITHUB_SHA:-}
  if [[ -n ${GITHUB_EVENT_PATH:-} && -f $GITHUB_EVENT_PATH ]]; then
    head_sha=$(jq -r --arg sha "$head_sha" '.pull_request.head.sha // $sha' "$GITHUB_EVENT_PATH")
  fi
  if [[ -n ${GITHUB_REPOSITORY:-} && -n ${GITHUB_RUN_ID:-} ]]; then
    run_url="${GITHUB_SERVER_URL:-https://github.com}/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
  fi
  jq -nc --arg label "$(scan_label "$scan")" --arg slug "$slug" \
    --arg server "${GITHUB_SERVER_URL:-https://github.com}" --arg repo "${GITHUB_REPOSITORY:-}" \
    --arg head "$head_sha" --arg run "$run_url" \
    --arg wf "${OSW_WORKFLOW_SHA:-}" \
    '{label: $label, marker: false, slug: $slug, server_url: $server, repository: $repo, head_sha: $head, run_url: $run, workflow_sha: $wf}'
}

# comment_body <document> <ctx>: the sticky comment's Markdown body.
comment_body() {
  jq -r -L "$lib" --argjson ctx "$(jq -c '.marker = true' <<<"$2")" 'include "render"; render($ctx)' "$1"
}

cmd_comment_body() {
  local document="$dir/$base.json"
  [[ -f $document ]] || osw_die "No prepared report for $tool at $document."
  comment_body "$document" "$(render_context)"
}

cmd_publish() {
  local document="$dir/$base.json" ctx pr_number="" uploads='[]'
  [[ -f $document ]] || osw_die "No prepared report for $tool at $document."
  [[ -f $dir/uploads.json ]] && uploads=$(<"$dir/uploads.json")
  if [[ -n ${GITHUB_EVENT_PATH:-} && -f $GITHUB_EVENT_PATH ]]; then
    pr_number=$(jq -r '.pull_request.number // empty' "$GITHUB_EVENT_PATH")
  fi
  ctx=$(render_context)

  osw_summary "$(jq -r -L "$lib" --argjson ctx "$ctx" 'include "render"; render($ctx)' "$document")"
  osw_summary ""

  if [[ ${OSW_UPLOAD_SARIF:-false} == true && -s $dir/upload/$base.sarif && ${OSW_CODE_SCANNING_OUTCOME:-} == failure ]]; then
    local what="category $category"
    [[ -n $category ]] || what="of $tool, with one category per run,"
    osw_warn "The Code Scanning upload of the SARIF $what failed; the SARIF artifact and the step summary still hold every finding."
  fi

  if [[ ${OSW_POST_PR_COMMENT:-true} == true && ${GITHUB_EVENT_NAME:-} == pull_request* && -n $pr_number ]]; then
    local body active
    body=$(comment_body "$document" "$ctx")
    active=$(jq -r '[.findings[] | select(.excluded == null)] | length' "$document")
    "$script_dir/comment.sh" "$pr_number" "<!-- oss-security-workflows:$tool${slug:+:$slug} -->" "$body" "$active" "$tool" || true
  fi

  mkdir -p "$temp/gates"
  jq -c --arg tool "$tool" --arg scan "$scan" --arg label "$(scan_label "$scan")" --arg exclusions "$exclusions_input" \
    --argjson uploads "$uploads" '{
      tool: $tool, scan: $scan, label: $label,
      input: .gate.input, exclusions_input: $exclusions, fail_on: .gate.fail_on,
      breached: .gate.breached, blocking: .gate.blocking, default: .gate.default, counts: .counts,
      duplicates: [$uploads[] | select(.status == "duplicate") | .name]
    }' "$document" >"$temp/gates/$tool.json"
}

case ${1:-} in
  prepare) cmd_prepare ;;
  check-uploads) cmd_check_uploads ;;
  publish) cmd_publish ;;
  comment-body) cmd_comment_body ;;
  *) osw_die "usage: report-findings.sh prepare | check-uploads | publish | comment-body" ;;
esac
