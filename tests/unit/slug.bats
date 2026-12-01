#!/usr/bin/env bats
# Tests for osw_slug in .github/actions/lib/common.sh.

load helpers

setup() {
  # shellcheck source=../../.github/actions/lib/common.sh
  source "$OSW_LIB/common.sh"
}

@test "a slug with spaces becomes lower-case with hyphens" {
  assert_equal "$(osw_slug "Worker Image")" "worker-image"
}

@test "a slug of symbols only becomes empty" {
  assert_equal "$(osw_slug "///")" ""
}

@test "repeated hyphens collapse and leading and trailing hyphens go" {
  assert_equal "$(osw_slug "--API//v2--")" "api-v2"
}

@test "dots and underscores are kept" {
  assert_equal "$(osw_slug "e2e_sca.planted")" "e2e_sca.planted"
}

@test "a slug is cut to 100 characters without a trailing hyphen or dot" {
  long=$(printf 'a%.0s' {1..99})
  assert_equal "$(osw_slug "${long}-bcd")" "$long"
  assert_equal "$(osw_slug "${long}.x")" "$long"
  [[ $(osw_slug "$(printf 'b%.0s' {1..150})" | wc -c) -eq 100 ]]
}

@test "an unchanged slug stays the same" {
  assert_equal "$(osw_slug "e2e-sca-planted")" "e2e-sca-planted"
}

@test "non-ASCII characters are replaced" {
  assert_equal "$(osw_slug "café-api")" "caf-api"
}
