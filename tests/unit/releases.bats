#!/usr/bin/env bats
# Tests for scripts/draft-release.sh and scripts/publish-release.sh against a
# temporary repository with a bare remote and a stubbed gh.

load helpers

setup() {
  export GIT_CONFIG_GLOBAL="$BATS_TEST_TMPDIR/gitconfig"
  git config --global user.email fixture@example.test
  git config --global user.name fixture
  git config --global commit.gpgsign false
  git config --global tag.gpgsign false
  git config --global init.defaultBranch main
  remote="$BATS_TEST_TMPDIR/remote.git"
  repo="$BATS_TEST_TMPDIR/repo"
  git init -q --bare "$remote"
  git init -q "$repo"
  mkdir -p "$repo/scripts"
  cp "$OSW_REPO_ROOT/scripts/draft-release.sh" "$OSW_REPO_ROOT/scripts/publish-release.sh" "$repo/scripts/"
  printf '1\n' >"$repo/.project-version"
  git -C "$repo" add -A && git -C "$repo" commit -qm first
  git -C "$repo" remote add origin "$remote"
  git -C "$repo" push -q origin main
  first=$(git -C "$repo" rev-parse HEAD)
  printf 'x\n' >"$repo/x" && git -C "$repo" add x && git -C "$repo" commit -qm second && git -C "$repo" push -q origin main
  second=$(git -C "$repo" rev-parse HEAD)
  osw_use_stubs gh
  printf '[]\n' >"$BATS_TEST_TMPDIR/releases.json"
  osw_stub_handler gh <<HANDLER
case "\$1 \$2" in
  "release list") jq -r "\${@: -1}" "$BATS_TEST_TMPDIR/releases.json" 2>/dev/null || jq -r '.[] | select(.isDraft) | .tagName' "$BATS_TEST_TMPDIR/releases.json" ;;
  "release view") cat "$BATS_TEST_TMPDIR/view.json" ;;
  *) : ;;
esac
HANDLER
}

run_script() { # run_script <script> [args...]
  local script=$1
  shift
  osw_run GIT_CONFIG_GLOBAL="$GIT_CONFIG_GLOBAL" PATH="$PATH" bash -c 'cd "$0" && exec "$@"' "$repo" "./scripts/$script" "$@"
}

@test "first release: a draft v1.0.0 targeting the pushed commit" {
  run_script draft-release.sh
  assert_success
  assert_output_contains "Drafted v1.0.0 at ${second:0:7}"
  assert_file_contains "$STUB_LOG" "gh release create v1.0.0 --draft --target $second --title v1.0.0 --generate-notes"
}

@test "next patch: the draft after the highest v1 tag replaces the old draft, and published releases are never deleted" {
  git -C "$repo" push -q origin "$first:refs/tags/v1.0.2" "$first:refs/tags/v1.0.3" "$first:refs/tags/v2.0.0"
  printf '[{"tagName": "v1.0.3", "isDraft": false}, {"tagName": "v1.0.4", "isDraft": true}]\n' >"$BATS_TEST_TMPDIR/releases.json"
  run_script draft-release.sh
  assert_success
  assert_output_contains "Drafted v1.0.4"
  assert_file_contains "$STUB_LOG" "gh release delete v1.0.4 --yes" "gh release create v1.0.4 --draft --target $second"
  refute_file_contains "$STUB_LOG" "gh release delete v1.0.3"
}

@test "versions sort numerically, not as text" {
  git -C "$repo" push -q origin "$first:refs/tags/v1.0.9" "$first:refs/tags/v1.0.10" "$first:refs/tags/v1.2.0"
  run_script draft-release.sh
  assert_output_contains "Drafted v1.2.1"
}

@test "publishing v1.0.4 publishes the draft and moves v1 to its commit on the remote" {
  printf '{"tagName": "v1.0.4", "isDraft": true, "targetCommitish": "%s"}\n' "$second" >"$BATS_TEST_TMPDIR/view.json"
  run_script publish-release.sh v1.0.4
  assert_success
  assert_file_contains "$STUB_LOG" "gh release edit v1.0.4 --draft=false"
  assert_equal "$(git -C "$remote" rev-parse refs/tags/v1)" "$second"
}

@test "an already published release only moves v1, which is also the rollback" {
  git -C "$repo" push -q origin "$second:refs/tags/v1.0.4" "$second:refs/tags/v1" "$first:refs/tags/v1.0.3"
  printf '{"tagName": "v1.0.3", "isDraft": false, "targetCommitish": "main"}\n' >"$BATS_TEST_TMPDIR/view.json"
  run_script publish-release.sh v1.0.3
  assert_success
  assert_output_contains "v1.0.3 is already published; moving v1 only"
  refute_file_contains "$STUB_LOG" "release edit"
  assert_equal "$(git -C "$remote" rev-parse refs/tags/v1)" "$first"
}

@test "a tag that is not vX.Y.Z is refused" {
  run_script publish-release.sh 1.0.4
  assert_failure
  assert_output_contains "'1.0.4' is not a release tag; use vX.Y.Z"
}

@test "a major that differs from .project-version at the release commit is refused" {
  printf '{"tagName": "v2.0.0", "isDraft": true, "targetCommitish": "%s"}\n' "$second" >"$BATS_TEST_TMPDIR/view.json"
  run_script publish-release.sh v2.0.0
  assert_failure
  assert_output_contains "v2.0.0 is a v2 release, but .project-version at ${second:0:7} holds 1"
}

@test "a push refused with GitHub's workflow-permission message prints it and names the missing credential" {
  cat >"$remote/hooks/pre-receive" <<'HOOK'
#!/usr/bin/env bash
while read -r old new ref; do
  if [[ $ref == refs/tags/v1 ]]; then
    echo "refusing to allow a GitHub App to create or update workflow \`.github/workflows/security.yml\` without \`workflows\` permission" >&2
    exit 1
  fi
done
HOOK
  chmod +x "$remote/hooks/pre-receive"
  printf '{"tagName": "v1.0.4", "isDraft": true, "targetCommitish": "%s"}\n' "$second" >"$BATS_TEST_TMPDIR/view.json"
  run_script publish-release.sh v1.0.4
  assert_failure
  assert_output_contains "refusing to allow a GitHub App to create or update workflow" "needs your own credential: SSH access, or an HTTPS token with the workflow scope"
}
