#!/usr/bin/env bats
# Static checks of this repository's workflows and composite actions, parsed with
# yq: SHA pins with version comments, timeouts, no expressions inside run
# scripts, and CI steps that call just recipes only. Each check is a function
# that takes a file, so the planted-violation tests run it on a modified copy.

load helpers

workflows() { find "$OSW_REPO_ROOT/.github/workflows" -name '*.yml' | sort; }
actions() { find "$OSW_REPO_ROOT/.github/actions" -name 'action.yml' | sort; }

# pin_problems <file>: third-party uses: not pinned to a 40-character SHA with a
# "# vX.Y.Z" comment. Local (./) and docker:// references are exempt.
pin_problems() {
  local file=$1 number line value
  while IFS= read -r line; do
    number=${line%%:*}
    line=${line#*:}
    value=$(sed -E 's/^[[:space:]-]*uses:[[:space:]]*//; s/^["'\'']//' <<<"$line")
    case $value in
      ./* | docker://*) continue ;;
    esac
    if [[ ! $value =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}[\"\']?\ \#\ v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      echo "$file:$number: not pinned to a full commit SHA with a # vX.Y.Z comment: $value"
    fi
  done < <(grep -nE '^[[:space:]-]*uses:' "$file" || true)
}

# timeout_problems <workflow>: jobs without timeout-minutes (reusable workflow
# calls cannot set one and are exempt).
timeout_problems() {
  yq '.jobs | to_entries[] | select(.value.uses == null and .value["timeout-minutes"] == null) | "'"$1"': job " + .key + " has no timeout-minutes"' "$1"
}

# run_just_problems <workflow>: run: steps that do not start with "just ".
run_just_problems() {
  yq '.jobs | to_entries[] | .key as $job | .value.steps // [] | .[] | select(.run != null and (.run | test("^just ") | not)) | "'"$1"': line " + (.run | line | tostring) + ": step \"" + (.name // "unnamed") + "\" in job " + $job + " runs a command that is not a just recipe"' "$1"
}

# expression_problems <file>: ${{ }} inside a run script (workflow or action).
expression_problems() {
  yq '(.jobs.*.steps[]?, .runs.steps[]?) | select(.run != null and (.run | contains("${{"))) | "'"$1"': line " + (.run | line | tostring) + ": run script contains ${{ (pass values through env)"' "$1"
}

@test "every third-party action in workflows and composite actions is pinned by SHA with a version comment" {
  local problems="" file
  while IFS= read -r file; do problems+=$(pin_problems "$file"); done < <(
    workflows
    actions
  )
  [[ -z $problems ]] || fail "$problems"
}

@test "the pin check fails and names the file and line for a tag-pinned action" {
  cp "$OSW_REPO_ROOT/.github/workflows/ci.yml" "$BATS_TEST_TMPDIR/ci.yml"
  printf '      - uses: actions/checkout@v7\n' >>"$BATS_TEST_TMPDIR/ci.yml"
  run pin_problems "$BATS_TEST_TMPDIR/ci.yml"
  assert_output_contains "$BATS_TEST_TMPDIR/ci.yml:$(wc -l <"$BATS_TEST_TMPDIR/ci.yml"): not pinned to a full commit SHA" "actions/checkout@v7"
}

@test "the pin check fails on a SHA pin without a version comment" {
  printf 'steps:\n  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n' >"$BATS_TEST_TMPDIR/action.yml"
  run pin_problems "$BATS_TEST_TMPDIR/action.yml"
  assert_output_contains "action.yml:2: not pinned to a full commit SHA with a # vX.Y.Z comment"
}

@test "every job in every workflow has a timeout" {
  local problems="" file
  while IFS= read -r file; do problems+=$(timeout_problems "$file"); done < <(workflows)
  [[ -z $problems ]] || fail "$problems"
}

@test "the timeout check fails on a job without timeout-minutes" {
  yq 'del(.jobs.lint["timeout-minutes"])' "$OSW_REPO_ROOT/.github/workflows/ci.yml" >"$BATS_TEST_TMPDIR/ci.yml"
  run timeout_problems "$BATS_TEST_TMPDIR/ci.yml"
  assert_output_contains "job lint has no timeout-minutes"
}

@test "every run: step in ci.yml starts with just" {
  run run_just_problems "$OSW_REPO_ROOT/.github/workflows/ci.yml"
  assert_success
  assert_equal "$output" ""
}

@test "the just check fails and names the step for a planted inline command" {
  yq '.jobs.lint.steps += [{"name": "Inline", "run": "shellcheck scripts/*.sh"}]' \
    "$OSW_REPO_ROOT/.github/workflows/ci.yml" >"$BATS_TEST_TMPDIR/ci.yml"
  run run_just_problems "$BATS_TEST_TMPDIR/ci.yml"
  assert_output_contains 'step "Inline" in job lint runs a command that is not a just recipe'
}

@test "no run script in a workflow or composite action contains an expression" {
  local problems="" file
  while IFS= read -r file; do problems+=$(expression_problems "$file"); done < <(
    workflows
    actions
  )
  [[ -z $problems ]] || fail "$problems"
}

@test "the expression check fails on \${{ inside a run script" {
  yq '.jobs.lint.steps += [{"name": "Injected", "run": "just lint-shell ${{ github.event.pull_request.title }}"}]' \
    "$OSW_REPO_ROOT/.github/workflows/ci.yml" >"$BATS_TEST_TMPDIR/ci.yml"
  run expression_problems "$BATS_TEST_TMPDIR/ci.yml"
  assert_output_contains 'run script contains ${{'
}

@test "ci.yml triggers on pull requests, the merge queue and pushes to main, with no default permissions" {
  local ci="$OSW_REPO_ROOT/.github/workflows/ci.yml"
  assert_equal "$(yq '.on | keys | join(",")' "$ci")" "pull_request,merge_group,push"
  assert_equal "$(yq '.on.push.branches | join(",")' "$ci")" "main"
  assert_equal "$(yq -o=json -I=0 '.permissions' "$ci")" "{}"
  assert_equal "$(yq '.concurrency["cancel-in-progress"]' "$ci")" "\${{ github.event_name == 'pull_request' }}"
}

@test "the Checks job needs every other job except Security and runs always" {
  local ci="$OSW_REPO_ROOT/.github/workflows/ci.yml"
  assert_equal "$(yq '.jobs.checks.name' "$ci")" "Checks"
  assert_equal "$(yq '.jobs.checks.if' "$ci")" "\${{ always() }}"
  local expected actual
  expected=$(yq '.jobs | keys | .[] | select(. != "checks" and . != "security")' "$ci" | sort | paste -sd,)
  actual=$(yq '.jobs.checks.needs[]' "$ci" | sort | paste -sd,)
  assert_equal "$actual" "$expected"
}

# --- security.yml -------------------------------------------------------------

security_yml="$OSW_REPO_ROOT/.github/workflows/security.yml"
runs_on_expression="\${{ startsWith(inputs.runs-on, '[') && fromJSON(inputs.runs-on) || inputs.runs-on }}"

# as_json <workflow>: the workflow as JSON, so the checks can use jq.
as_json() { yq -o=json -I=0 '.' "$1"; }

# permission_comments <workflow>: for each job, the comment on its permissions
# line and on each permission line.
permission_comments() {
  yq -o=json -I=0 '.jobs | to_entries | map({"key": .key, "value": {"self": (.value.permissions | line_comment), "keys": ((.value.permissions // {}) | to_entries | map({"key": .key, "value": (.value | line_comment)}) | from_entries)}}) | from_entries' "$1"
}

# interface_problems <workflow>: triggers, names and descriptions.
interface_problems() {
  as_json "$1" | jq -r '
    (if (.on | keys) != ["workflow_call"] then "triggers other than workflow_call: " + (.on | keys | join(", ")) else empty end),
    (if .name != "Security" then "the workflow name must be Security" else empty end),
    (.on.workflow_call.inputs // {} | keys[] | select(test("^[a-z][a-z0-9]*(-[a-z0-9]+)*$") | not) | "input \(.) is not kebab-case"),
    (.on.workflow_call.outputs // {} | keys[] | select(test("^[a-z][a-z0-9]*(-[a-z0-9]+)*$") | not) | "output \(.) is not kebab-case"),
    (.on.workflow_call.secrets // {} | keys[] | select(test("^[A-Z][A-Z0-9]*(_[A-Z0-9]+)*$") | not) | "secret \(.) is not UPPER_SNAKE_CASE"),
    (.on.workflow_call.secrets // {} | to_entries[] | select(.value.required != false) | "secret \(.key) must be required: false"),
    ((.on.workflow_call.inputs // {} | to_entries[] | ["input", .]),
     (.on.workflow_call.secrets // {} | to_entries[] | ["secret", .]),
     (.on.workflow_call.outputs // {} | to_entries[] | ["output", .])
      | select((.[1].value.description // "") | test("^[A-Z].*[.]$") | not)
      | "\(.[0]) \(.[1].key) needs a full-sentence description")
  '
}

# permission_problems <workflow>: the allowed permission set of each job, a comment
# on every permission line, and no top-level permissions.
permission_problems() {
  as_json "$1" | jq -r --argjson comments "$(permission_comments "$1")" '
    {"actions": "read", "contents": "read", "pull-requests": "write", "security-events": "write"} as $base
    | {"actions": "read", "contents": "read", "pull-requests": "write"} as $scorecard
    | (if has("permissions") then "the workflow must not declare top-level permissions" else empty end),
      (.jobs | to_entries[] | .key as $job | .value.permissions as $p | $comments[$job] as $c
        | if $job == "container-scan" or $job == "zap" or $job == "attest-sbom" then
            (if $p != null then "job \($job) must declare no permissions block" else empty end)
          elif $job == "plan" or $job == "result" then
            (if $p != {} then "job \($job) must declare permissions: {}"
             elif ($c.self // "") == "" then "job \($job): permissions: {} needs a comment saying why"
             else empty end)
          else
            (if $job == "scorecard" then $scorecard else $base end) as $allowed
            | (if $p != $allowed then "job \($job) permissions must be exactly \($allowed | tojson)" else empty end),
              ($p // {} | keys[] | select(($c.keys[.] // "") == "") | "job \($job): permission \(.) needs a comment saying why")
          end)
  '
}

# job_problems <workflow>: runs-on, timeouts, checkouts, secrets and Result's needs.
job_problems() {
  as_json "$1" | jq -r --arg expr "$runs_on_expression" '
    (.jobs | to_entries[] | select(.value["runs-on"] != $expr) | "job \(.key) must use the shared runs-on expression"),
    (.jobs | to_entries[] | select(.key == "plan" or .key == "result") | select(.value["timeout-minutes"] != 5) | "job \(.key) must time out after 5 minutes"),
    (.jobs | to_entries[] | select(.key != "plan" and .key != "result") | select(.value["timeout-minutes"] != "${{ inputs.timeout-minutes }}") | "scan job \(.key) must use timeout-minutes: ${{ inputs.timeout-minutes }}"),
    (.jobs | to_entries[] | .key as $job | .value.steps[]? | select((.uses // "") | test("^actions/checkout@")) | select(.with["persist-credentials"] != false) | "job \($job): a checkout step lacks persist-credentials: false"),
    ((.env // {}) | tostring | select(test("secrets\\.")) | "a secret is mapped in the workflow-level env"),
    (.jobs | to_entries[] | select((.value.env // {}) | tostring | test("secrets\\.")) | "job \(.key) maps a secret in its job-level env"),
    (.jobs | to_entries[] | .key as $job | .value.steps[]? | select((.with // {}) | tostring | test("secrets\\.")) | "job \($job): a secret is passed through with:, not step env"),
    ((.jobs | keys | map(select(. != "result")) | sort) as $others
      | (.jobs.result.needs // [] | sort) as $needs
      | if $needs != $others then "result.needs \($needs) must equal every other job \($others)" else empty end),
    (.jobs.result | select(.if != "${{ always() }}") | "result must run with if: ${{ always() }}"),
    (.jobs.scorecard.permissions // {} | keys[] | select(. == "id-token" or . == "security-events") | "job scorecard must not request \(.)")
  '
}

@test "security.yml: the interface passes its static checks" {
  run interface_problems "$security_yml"
  assert_success
  assert_equal "$output" ""
}

@test "security.yml: the interface check fails on a second trigger, a bad name and a missing description" {
  yq '.on.push = {} | .on.workflow_call.inputs["Bad_Name"] = {"type": "string"} | .on.workflow_call.secrets.REGISTRY_PASSWORD.description = "lower case"' \
    "$security_yml" >"$BATS_TEST_TMPDIR/security.yml"
  run interface_problems "$BATS_TEST_TMPDIR/security.yml"
  assert_output_contains "triggers other than workflow_call" "input Bad_Name is not kebab-case" "input Bad_Name needs a full-sentence description" \
    "secret REGISTRY_PASSWORD needs a full-sentence description"
}

@test "security.yml: every job holds only its allowed permissions, each with a comment" {
  run permission_problems "$security_yml"
  assert_success
  assert_equal "$output" ""
}

@test "security.yml: the permission check fails on extra permissions, a missing comment and top-level permissions" {
  yq '.permissions = {"contents": "read"} | .jobs.plan.permissions = {"contents": "read"}' "$security_yml" >"$BATS_TEST_TMPDIR/security.yml"
  run permission_problems "$BATS_TEST_TMPDIR/security.yml"
  assert_output_contains "the workflow must not declare top-level permissions" "job plan must declare permissions: {}"
  yq '.jobs.plan.permissions line_comment = ""' "$security_yml" >"$BATS_TEST_TMPDIR/security.yml"
  run permission_problems "$BATS_TEST_TMPDIR/security.yml"
  assert_output_contains "job plan: permissions: {} needs a comment saying why"
}

@test "security.yml: a container-scan permissions block and scorecard security-events fail the check" {
  yq '.jobs["container-scan"] = {"permissions": {"contents": "read"}} | .jobs.scorecard = {"permissions": {"actions": "read", "contents": "read", "pull-requests": "write", "security-events": "write"}}' \
    "$security_yml" >"$BATS_TEST_TMPDIR/security.yml"
  run permission_problems "$BATS_TEST_TMPDIR/security.yml"
  assert_output_contains "job container-scan must declare no permissions block" "job scorecard permissions must be exactly"
  run job_problems "$BATS_TEST_TMPDIR/security.yml"
  assert_output_contains "job scorecard must not request security-events"
}

@test "security.yml: jobs, timeouts, checkouts, secrets and Result's needs pass their static checks" {
  run job_problems "$security_yml"
  assert_success
  assert_equal "$output" ""
}

@test "security.yml: the job check fails on each planted violation" {
  yq '.jobs.plan["runs-on"] = "ubuntu-latest"
    | .jobs.result["timeout-minutes"] = 10
    | .jobs.plan.steps[1].with["persist-credentials"] = true
    | .jobs.plan.env = {"TOKEN": "${{ secrets.SCORECARD_TOKEN }}"}
    | .jobs.extra = {"runs-on": "x", "timeout-minutes": 1, "steps": [{"uses": "x/y@v1", "with": {"t": "${{ secrets.REGISTRY_PASSWORD }}"}}]}' \
    "$security_yml" >"$BATS_TEST_TMPDIR/security.yml"
  run job_problems "$BATS_TEST_TMPDIR/security.yml"
  assert_output_contains "job plan must use the shared runs-on expression" "job result must time out after 5 minutes" \
    "job plan: a checkout step lacks persist-credentials: false" "job plan maps a secret in its job-level env" \
    "scan job extra must use timeout-minutes" "job extra: a secret is passed through with:" "result.needs"
}

@test "security.yml: input defaults match the plan fixture and the default gates" {
  run yq -o=json -I=0 '.on.workflow_call.inputs | map_values(.default)' "$security_yml"
  assert_equal "$(jq -S -c . <<<"$output")" "$(jq -S -c . "$OSW_SAMPLES/plan-scans/defaults.json")"
  gates=$(jq -c -n -L "$OSW_LIB" 'include "gate"; default_gates')
  assert_equal "$(jq -S -c 'with_entries(select(.key | endswith("-fail-on")))' <<<"$output")" "$(jq -S -c . <<<"$gates")"
}

@test "security.yml: documentation never shows a caller inheriting secrets" {
  # A YAML line that inherits secrets, as a caller example would show it.
  if grep -rnE '^[[:space:]]*secrets:[[:space:]]*inherit' "$OSW_REPO_ROOT/README.md" "$OSW_REPO_ROOT/docs" 2>/dev/null; then
    fail "documentation shows secrets: inherit"
  fi
}

@test "the scheduled self-scan runs weekly and on dispatch with Scorecard, the full secrets history and SARIF" {
  local file="$OSW_REPO_ROOT/.github/workflows/scheduled-security.yml"
  assert_equal "$(yq '.on.schedule[0].cron' "$file")" "17 5 * * 1"
  assert_equal "$(yq '.on | has("workflow_dispatch")' "$file")" true
  assert_equal "$(yq -o=json -I=0 '.jobs.security.with' "$file" | jq -c '{scorecard, "secrets-history": .["secrets-history"], "upload-sarif": .["upload-sarif"]}')" '{"scorecard":true,"secrets-history":"full","upload-sarif":true}'
  assert_equal "$(yq '.jobs.security.uses' "$file")" ./.github/workflows/security.yml
}

@test "security.yml: the optional scanners add no secret; the declared secrets are exactly the base three" {
  assert_equal "$(yq -o=json -I=0 '.on.workflow_call.secrets | keys' "$security_yml")" '["REGISTRY_USERNAME","REGISTRY_PASSWORD","SCORECARD_TOKEN"]'
}

@test "security.yml: the token-free optional jobs hold the base permissions, and zap and attest-sbom inherit" {
  local job
  for job in osv-scanner codeql trufflehog; do
    assert_equal "$(yq -o=json -I=0 ".jobs[\"$job\"].permissions" "$security_yml")" '{"actions":"read","contents":"read","pull-requests":"write","security-events":"write"}'
  done
  for job in zap attest-sbom; do
    yq -e ".jobs[\"$job\"]" "$security_yml" >/dev/null 2>&1 || continue
    assert_equal "$(yq ".jobs[\"$job\"] | has(\"permissions\")" "$security_yml")" false
  done
  yq '.jobs.zap.permissions = {"packages": "read"} | .jobs["osv-scanner"].permissions["id-token"] = "write"' "$security_yml" >"$BATS_TEST_TMPDIR/security.yml"
  run permission_problems "$BATS_TEST_TMPDIR/security.yml"
  assert_output_contains "job zap must declare no permissions block" "job osv-scanner permissions must be exactly"
}

@test "security.yml: the attestation runs after the container scan whatever its gate, and maps its outputs" {
  assert_equal "$(yq -o=json -I=0 '.jobs["attest-sbom"].needs' "$security_yml")" '["plan","container-scan"]'
  if [[ $(yq '.jobs["attest-sbom"].if' "$security_yml") == *"needs.container-scan.result"* ]]; then
    fail "the attest-sbom job's if: must not refer to needs.container-scan.result"
  fi
  assert_equal "$(yq '.jobs["attest-sbom"].if' "$security_yml")" "\${{ !cancelled() && needs.plan.result == 'success' && fromJSON(needs.plan.outputs.run)['attest-sbom'] }}"
  assert_equal "$(yq '.on.workflow_call.outputs["sbom-attestation-url"].value' "$security_yml")" "\${{ jobs.attest-sbom.outputs.attestation-url }}"
  assert_equal "$(yq '.on.workflow_call.outputs["sbom-attestation-id"].value' "$security_yml")" "\${{ jobs.attest-sbom.outputs.attestation-id }}"
}
