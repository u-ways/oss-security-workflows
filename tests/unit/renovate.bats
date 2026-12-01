#!/usr/bin/env bats
# Tests for .github/renovate.json, read with jq.

load helpers

setup() { config="$OSW_REPO_ROOT/.github/renovate.json"; }

@test "updates wait 7 days globally and for both the versions.json manager and GitHub Actions" {
  assert_equal "$(jq -r '.minimumReleaseAge' "$config")" "7 days"
  assert_equal "$(jq -r '.packageRules[] | select(.matchManagers == ["custom.jsonata"]) | .minimumReleaseAge' "$config")" "7 days"
  assert_equal "$(jq -r '.packageRules[] | select(.matchManagers == ["github-actions"]) | .minimumReleaseAge' "$config")" "7 days"
}

@test "updates are labelled dependencies, checks are strict, and test data is ignored" {
  assert_equal "$(jq -c '.labels' "$config")" '["dependencies"]'
  assert_equal "$(jq -r '.internalChecksFilter' "$config")" strict
  assert_equal "$(jq -r '.ignorePaths | index("tests/fixtures/**") != null' "$config")" true
}

@test "actions are pinned by digest with version comments" {
  assert_equal "$(jq -r '.packageRules[] | select(.matchManagers == ["github-actions"]) | .pinDigests' "$config")" true
  assert_equal "$(jq -r '.extends | index("helpers:pinGitHubActionDigestsToSemver") != null' "$config")" true
}

@test "jsonata managers read versions.json: tools from GitHub releases, images from the registry with digests" {
  assert_equal "$(jq -c '[.customManagers[] | [.customType, .fileFormat, .managerFilePatterns[0]]] | unique' "$config")" '[["jsonata","json","/^versions\\.json$/"]]'
  assert_file_contains "$config" '\"datasource\": \"github-releases\"' '\"currentDigest\": $v.digest, \"datasource\": \"docker\"'
}

@test "a tool with a tag template reads its version from tags of that form only, as the CodeQL bundle does" {
  assert_file_contains "$config" '$v.tag ? \"^\" & $replace($v.tag, \"{version}\", \"(?<version>.+)\") & \"$\" : \"^v?(?<version>.+)$\"'
  assert_equal "$(jq -r '.tools["codeql-bundle"].tag' "$OSW_REPO_ROOT/versions.json")" "codeql-bundle-v{version}"
}
