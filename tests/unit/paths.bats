#!/usr/bin/env bats
# Tests for .github/actions/lib/paths.sh: path validation, exclude-paths parsing,
# prefix matching and translation for syft and Opengrep.

load helpers

setup() {
  # shellcheck source=../../.github/actions/lib/common.sh
  source "$OSW_LIB/common.sh"
  # shellcheck source=../../.github/actions/lib/paths.sh
  source "$OSW_LIB/paths.sh"
}

@test "valid repository-relative paths have no problem" {
  for path in . services/api tests/fixtures .github/grant.yaml packages/@scope/pkg a+b/c_d-e.f; do
    assert_equal "$(osw_path_problem "$path")" ""
  done
}

@test "a path escaping the repository is rejected" {
  assert_equal "$(osw_path_problem services/../../etc)" "must not contain .. segments"
  assert_equal "$(osw_path_problem ../other)" "must not contain .. segments"
  assert_equal "$(osw_path_problem ..)" "must not contain .. segments"
}

@test "absolute paths, globs and whitespace are rejected" {
  assert_equal "$(osw_path_problem /etc)" "must be relative to the repository root, without a leading /"
  [[ -n $(osw_path_problem 'tests/*') ]]
  [[ -n $(osw_path_problem 'my dir') ]]
  [[ -n $(osw_path_problem 'a?b') ]]
  [[ -n $(osw_path_problem '') ]]
}

@test "a name that only starts with two dots is allowed" {
  assert_equal "$(osw_path_problem ..hidden/x)" ""
}

@test "the self-scan value splits on commas, trims entries and adds the reserved directory" {
  run osw_exclude_paths "tests/fixtures, tests/samples, tests/sast-rules"
  assert_success
  assert_equal "$output" $'tests/fixtures\ntests/samples\ntests/sast-rules\n.oss-security-workflows'
}

@test "exclude-paths splits on new lines and commas and drops empty entries and duplicates" {
  run osw_exclude_paths $'  docs/ ,,\n\n./build\r\ndocs\n'
  assert_equal "$output" $'docs\nbuild\n.oss-security-workflows'
}

@test "an empty exclude-paths still excludes the reserved directory" {
  run osw_exclude_paths ""
  assert_equal "$output" ".oss-security-workflows"
}

@test "prefix matching covers the entry and everything under it, and nothing beside it" {
  osw_path_under services/api/tests/x.py services/api/tests
  osw_path_under services/api/tests services/api/tests
  if osw_path_under services/api/tests2/x.py services/api/tests; then fail "tests2 matched tests"; fi
  if osw_path_under services/api services/api/tests; then fail "a parent matched its child"; fi
  osw_path_under tests/fixtures/secrets/planted/settings.py tests/fixtures
}

@test "paths are not relative to the working directory" {
  # working-directory services/api with exclude-paths services/api/tests
  osw_path_under services/api/tests/x.py "$(osw_exclude_paths services/api/tests | head -n1)"
}

@test "exclusions under a working directory translate for syft" {
  list=$(osw_exclude_paths "services/api/tests, docs")
  run osw_syft_excludes services/api "$list"
  assert_equal "$output" "./tests/**"
}

@test "exclusions at the repository root translate for syft, reserved directory included" {
  list=$(osw_exclude_paths "tests/fixtures")
  run osw_syft_excludes . "$list"
  assert_equal "$output" $'./tests/fixtures/**\n./.oss-security-workflows/**'
}

@test "an entry equal to the working directory excludes all of it" {
  run osw_syft_excludes services/api "services/api"
  assert_equal "$output" "./**"
}

@test "Opengrep excludes are anchored at the project root" {
  list=$(osw_exclude_paths "tests/fixtures, tests/samples")
  run osw_opengrep_excludes "$list"
  assert_equal "$output" $'--exclude=/tests/fixtures\n--exclude=/tests/samples\n--exclude=/.oss-security-workflows'
}

@test "paths relative to a directory" {
  assert_equal "$(osw_relative_to services/api services/api/tests)" "tests"
  assert_equal "$(osw_relative_to . docs)" "docs"
  assert_equal "$(osw_relative_to services/api docs)" ""
  assert_equal "$(osw_relative_to services/api services/api)" "."
}
