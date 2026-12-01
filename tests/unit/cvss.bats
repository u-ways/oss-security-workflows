#!/usr/bin/env bats
# Tests for .github/actions/lib/cvss.jq: score strings to levels.

load helpers

level() {
  jq -rn -L "$OSW_LIB" --arg s "$1" 'include "cvss"; $s | cvss_level'
}

@test "scores map to levels with Code Scanning's thresholds" {
  assert_equal "$(level 10.0)" CRITICAL
  assert_equal "$(level 9.0)" CRITICAL
  assert_equal "$(level 8.99)" HIGH
  assert_equal "$(level 7.0)" HIGH
  assert_equal "$(level 4.0)" MEDIUM
  assert_equal "$(level 0.1)" LOW
}

@test "zero, words, empty strings and out-of-range scores are UNKNOWN" {
  assert_equal "$(level 0)" UNKNOWN
  assert_equal "$(level HIGH)" UNKNOWN
  assert_equal "$(level "")" UNKNOWN
  assert_equal "$(level 10.5)" UNKNOWN
  assert_equal "$(level -1)" UNKNOWN
}

@test "numbers and null are accepted" {
  assert_equal "$(jq -rn -L "$OSW_LIB" 'include "cvss"; 8 | cvss_level')" HIGH
  assert_equal "$(jq -rn -L "$OSW_LIB" 'include "cvss"; null | cvss_level')" UNKNOWN
}

@test "cvss_valid accepts 0.1 to 10.0 only" {
  run jq -cn -L "$OSW_LIB" 'include "cvss"; ["0.1", "10.0", "8.0", "0", "10.1", "HIGH", ""] | map(cvss_valid)'
  assert_equal "$output" "[true,true,true,false,false,false,false]"
}
