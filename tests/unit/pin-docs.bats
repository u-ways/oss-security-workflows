#!/usr/bin/env bats
# Tests for scripts/pin-docs.sh with a stubbed gh.

load helpers

setup() {
  osw_use_stubs gh
  sha=$(printf 'ab%.0s' {1..20})
  osw_stub_handler gh <<HANDLER
case "\$1 \$2" in
  "release view") echo v1.0.0 ;;
  "api repos/u-ways/oss-security-workflows/commits/v1.0.0") echo "$sha" ;;
esac
HANDLER
  docs="$BATS_TEST_TMPDIR/docs-root"
  mkdir -p "$docs/docs"
  cp "$OSW_REPO_ROOT/README.md" "$docs/README.md"
  cp "$OSW_REPO_ROOT/docs/FAQ.md" "$docs/docs/FAQ.md"
}

@test "the README quick start pins the latest release's commit SHA with the version as a comment" {
  osw_run PATH="$PATH" OSW_DOCS_ROOT="$docs" "$OSW_REPO_ROOT/scripts/pin-docs.sh"
  assert_success
  assert_output_contains "Pinned security.yml to v1.0.0 ($sha)"
  assert_file_contains "$docs/README.md" "uses: u-ways/oss-security-workflows/.github/workflows/security.yml@$sha # v1.0.0"
  refute_file_contains "$docs/README.md" "security.yml@main" "security.yml@<commit-sha>" "security.yml@<sha>" "<!-- unreleased:start -->" "Until \`v1.0.0\` is published"
}

@test "an existing pin moves to the new release" {
  printf 'uses: u-ways/oss-security-workflows/.github/workflows/security.yml@%s # v0.9.9\n' "$(printf 'cd%.0s' {1..20})" >"$docs/docs/OLD.md"
  osw_run PATH="$PATH" OSW_DOCS_ROOT="$docs" "$OSW_REPO_ROOT/scripts/pin-docs.sh"
  assert_success
  assert_equal "$(cat "$docs/docs/OLD.md")" "uses: u-ways/oss-security-workflows/.github/workflows/security.yml@$sha # v1.0.0"
}
