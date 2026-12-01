#!/usr/bin/env bats
# Tests for .github/rulesets and scripts/rulesets.sh with a stubbed gh.

load helpers

setup() {
  osw_use_stubs gh
  rulesets="$OSW_REPO_ROOT/.github/rulesets"
}

# live <file>: the stubbed API serves this ruleset as the live one, id 7.
live() {
  jq '. + {id: 7, source: "u-ways/example", node_id: "x", created_at: "2026-12-01T00:00:00Z"}' "$1" >"$BATS_TEST_TMPDIR/live.json"
  jq -n --slurpfile l "$BATS_TEST_TMPDIR/live.json" '[$l[0] | {id, name}]' >"$BATS_TEST_TMPDIR/list.json"
  osw_stub_handler gh <<HANDLER
case "\$*" in
  *"rulesets?per_page=100"*) jq -r "\$(sed -n 's/.*--jq //p' <<<"\$*")" "$BATS_TEST_TMPDIR/list.json" ;;
  *"rulesets/7"*) cat "$BATS_TEST_TMPDIR/live.json" ;;
esac
HANDLER
}

plan() { osw_run PATH="$PATH" OSW_REPOSITORY=u-ways/example OSW_RULESETS_DIR="$BATS_TEST_TMPDIR/rulesets" "$OSW_REPO_ROOT/scripts/rulesets.sh" plan; }

@test "the default-branch ruleset requires pull requests, squash, linear history, signatures and the two checks" {
  file="$rulesets/default-branch.json"
  assert_equal "$(jq -r '.name' "$file")" "Managed: Default branch"
  assert_equal "$(jq -c '.conditions.ref_name.include' "$file")" '["~DEFAULT_BRANCH"]'
  assert_equal "$(jq -c '[.rules[].type] | sort' "$file")" '["deletion","non_fast_forward","pull_request","required_linear_history","required_signatures","required_status_checks"]'
  assert_equal "$(jq -c '.rules[] | select(.type == "pull_request") | .parameters | [.required_approving_review_count, .required_review_thread_resolution, .allowed_merge_methods]' "$file")" '[0,true,["squash"]]'
  assert_equal "$(jq -c '.rules[] | select(.type == "required_status_checks") | .parameters | [.strict_required_status_checks_policy, [.required_status_checks[] | [.context, .integration_id]]]' "$file")" '[true,[["Checks",15368],["Security / Result",15368]]]'
  assert_equal "$(jq -c '.bypass_actors' "$file")" '[{"actor_id":5,"actor_type":"RepositoryRole","bypass_mode":"pull_request"}]'
}

@test "the release-tags ruleset blocks updating and deleting vX.Y.Z tags" {
  file="$rulesets/release-tags.json"
  assert_equal "$(jq -c '[.target, .conditions.ref_name.include, ([.rules[].type] | sort)]' "$file")" '["tag",["refs/tags/v*.*.*"],["deletion","update"]]'
}

@test "the floating-tags ruleset lets only administrators create, move or delete v<major> tags" {
  file="$rulesets/floating-tags.json"
  assert_equal "$(jq -c '[.target, .conditions.ref_name.include, .conditions.ref_name.exclude, ([.rules[].type] | sort)]' "$file")" \
    '["tag",["refs/tags/v*"],["refs/tags/v*.*.*"],["creation","deletion","update"]]'
  assert_equal "$(jq -c '.bypass_actors' "$file")" '[{"actor_id":5,"actor_type":"RepositoryRole","bypass_mode":"always"}]'
}

@test "plan reports no drift when the live rulesets match" {
  mkdir -p "$BATS_TEST_TMPDIR/rulesets"
  cp "$rulesets/default-branch.json" "$BATS_TEST_TMPDIR/rulesets/"
  live "$rulesets/default-branch.json"
  plan
  assert_success
  assert_output_contains "= Managed: Default branch matches default-branch.json"
}

@test "plan prints the difference and exits non-zero after an edit in the GitHub UI" {
  mkdir -p "$BATS_TEST_TMPDIR/rulesets"
  cp "$rulesets/default-branch.json" "$BATS_TEST_TMPDIR/rulesets/"
  jq '(.rules[] | select(.type == "pull_request") | .parameters.required_approving_review_count) = 1' "$rulesets/default-branch.json" >"$BATS_TEST_TMPDIR/drifted.json"
  live "$BATS_TEST_TMPDIR/drifted.json"
  plan
  assert_failure
  assert_output_contains '-        "required_approving_review_count": 1,' '+        "required_approving_review_count": 0,'
}

@test "plan reports a ruleset that is not on the repository yet" {
  mkdir -p "$BATS_TEST_TMPDIR/rulesets"
  cp "$rulesets/release-tags.json" "$BATS_TEST_TMPDIR/rulesets/"
  live "$rulesets/default-branch.json"
  plan
  assert_failure
  assert_output_contains "+ Managed: Release tags: not on u-ways/example yet"
}
