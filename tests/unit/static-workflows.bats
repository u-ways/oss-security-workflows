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
