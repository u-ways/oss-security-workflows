#!/usr/bin/env bats
# Tests for scripts/check-release-tags.sh against a temporary bare remote.

load helpers

setup() {
  export GIT_CONFIG_GLOBAL="$BATS_TEST_TMPDIR/gitconfig"
  git config --global user.email fixture@example.test
  git config --global user.name fixture
  git config --global commit.gpgsign false
  git config --global init.defaultBranch main
  remote="$BATS_TEST_TMPDIR/remote.git"
  repo="$BATS_TEST_TMPDIR/repo"
  git init -q --bare "$remote"
  git init -q "$repo"
  git -C "$repo" commit -q --allow-empty -m one
  one=$(git -C "$repo" rev-parse HEAD)
  git -C "$repo" commit -q --allow-empty -m two
  two=$(git -C "$repo" rev-parse HEAD)
  git -C "$repo" remote add origin "$remote"
  git -C "$repo" push -q origin "$one:refs/tags/v1.0.3" "$two:refs/tags/v1.0.4" "$one:refs/tags/v1"
}

check() { # check <tag>
  osw_run GIT_CONFIG_GLOBAL="$GIT_CONFIG_GLOBAL" OSW_TAG_WAIT=0 OSW_TAG_INTERVAL=0 \
    bash -c 'cd "$0" && exec "$@"' "$repo" "$OSW_REPO_ROOT/scripts/check-release-tags.sh" "$1"
}

@test "a release whose floating tag still points at the previous release fails, naming just publish-release" {
  check v1.0.4
  assert_failure
  assert_output_contains "::error title=Release::v1 does not point at v1.0.4" "Run just publish-release v1.0.4"
}

@test "a release the floating tag points at passes" {
  git -C "$repo" push -q --force origin "$two:refs/tags/v1"
  check v1.0.4
  assert_success
  assert_output_contains "v1 points at v1.0.4"
}

@test "an annotated release tag is compared by its commit" {
  git -C "$repo" tag -a -m "release" v1.0.5 "$two"
  git -C "$repo" push -q origin v1.0.5
  git -C "$repo" push -q --force origin "$two:refs/tags/v1"
  check v1.0.5
  assert_success
}

@test "a tag that is not vX.Y.Z fails" {
  check latest
  assert_failure
  assert_output_contains "'latest' is not a release tag"
}
