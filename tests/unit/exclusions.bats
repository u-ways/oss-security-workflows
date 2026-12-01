#!/usr/bin/env bats
# Tests for .github/actions/lib/exclusions.sh: parsing, validation, the 366-day
# cap, duplicates and the exclusive expiry.

load helpers

setup() {
  # shellcheck source=../../.github/actions/lib/common.sh
  source "$OSW_LIB/common.sh"
  # shellcheck source=../../.github/actions/lib/exclusions.sh
  source "$OSW_LIB/exclusions.sh"
  export OSW_TODAY=2027-01-30
}

@test "an exclusion is active while today is before its date" {
  run osw_exclusions_active "CVE-2026-1234,2027-01-31,waiting for upstream"
  assert_success
  assert_equal "$output" '[{"id":"CVE-2026-1234","until":"2027-01-31","reason":"waiting for upstream"}]'
}

@test "expiry is exclusive: on the date itself the exclusion is no longer active" {
  OSW_TODAY=2027-01-31
  run osw_exclusions_active "CVE-2026-1234,2027-01-31,waiting for upstream"
  assert_equal "$output" "[]"
  run osw_exclusions_expired sca-exclusions "CVE-2026-1234,2027-01-31,waiting for upstream"
  assert_output_contains "sca-exclusions line 1: the exclusion of CVE-2026-1234 expired on 2027-01-31; remove the line from sca-exclusions"
}

@test "an expired line is not a validation problem" {
  run osw_exclusions_check sca-exclusions "CVE-2026-1234,2026-01-01"
  assert_success
}

@test "blank lines, comments, CRLF and reasons with commas are accepted" {
  raw=$'# accepted risks\r\n\r\nGHSA-xxxx-yyyy-zzzz , 2027-03-01 , legal, then security, approved\r\n  python-weak-hash,2027-02-01\r\n'
  run osw_exclusions_check sast-exclusions "$raw"
  assert_success
  run osw_exclusions_json "$raw"
  assert_equal "$(jq -c '.[0]' <<<"$output")" '{"id":"GHSA-xxxx-yyyy-zzzz","until":"2027-03-01","reason":"legal, then security, approved","line":3,"active":true}'
  assert_equal "$(jq -c '.[1] | [.id, .line, .reason]' <<<"$output")" '["python-weak-hash",4,""]'
}

@test "IDs of every scanner kind are valid" {
  raw=$'CVE-2026-1234,2027-02-01\nGHSA-6757-jp84-gxfx,2027-02-01\npkg:npm/left-pad,2027-02-01\n@scope/pkg,2027-02-01\ntests/fixtures/secrets/planted/settings.py:generic-api-key:5,2027-02-01\nToken-Permissions,2027-02-01\nCKV_K8S_16,2027-02-01\npkg:npm/%40scope/x@1.0.0,2027-02-01'
  run osw_exclusions_check iac-exclusions "$raw"
  assert_success
}

@test "a malformed line fails with the input and line number" {
  run osw_exclusions_check sast-exclusions $'python-weak-hash,2027-02-01\nrule-x'
  assert_failure
  assert_output_contains 'sast-exclusions line 2: "rule-x" is not an exclusion; use ID,YYYY-MM-DD[,reason]'
}

@test "an invalid calendar date fails" {
  run osw_exclusions_check sast-exclusions "rule-x,2026-13-01"
  assert_failure
  assert_output_contains 'sast-exclusions line 1: "2026-13-01" is not a calendar date in the form YYYY-MM-DD'
  run osw_exclusions_check sast-exclusions "rule-x,2027-02-30"
  assert_output_contains '"2027-02-30" is not a calendar date'
  run osw_exclusions_check sast-exclusions "rule-x,31/01/2027"
  assert_output_contains '"31/01/2027" is not a calendar date'
}

@test "an ID that breaks the pattern fails" {
  run osw_exclusions_check sca-exclusions "-CVE,2027-02-01"
  assert_failure
  assert_output_contains '"-CVE" is not a valid ID'
  run osw_exclusions_check sca-exclusions "CVE 1,2027-02-01"
  assert_output_contains '"CVE 1" is not a valid ID'
}

@test "an exclusion three years ahead fails, saying exclusions may last at most 366 days" {
  run osw_exclusions_check sca-exclusions "CVE-2026-1234,2030-01-30"
  assert_failure
  assert_output_contains "sca-exclusions line 1: 2030-01-30 is more than 366 days away; exclusions may last at most 366 days"
}

@test "exactly 366 days ahead is accepted and 367 is not" {
  run osw_exclusions_check sca-exclusions "CVE-2026-1234,2028-01-31"
  assert_success
  run osw_exclusions_check sca-exclusions "CVE-2026-1234,2028-02-01"
  assert_failure
}

@test "an ID listed twice fails, naming both line numbers" {
  run osw_exclusions_check sca-exclusions $'CVE-2026-1234,2027-02-01\n# comment\nCVE-2026-1234,2027-03-01'
  assert_failure
  assert_output_contains "sca-exclusions line 3: CVE-2026-1234 is already excluded on line 1; list each ID once."
}

@test "every problem is reported, not only the first" {
  run osw_exclusions_check sca-exclusions $'bad line\nCVE-1,2026-13-01\nCVE-2,2031-01-01'
  assert_failure
  [[ $(grep -c '^sca-exclusions line' <<<"$output") -eq 3 ]]
}

@test "an empty input has no exclusions" {
  run osw_exclusions_check sca-exclusions ""
  assert_success
  run osw_exclusions_active ""
  assert_equal "$output" "[]"
}
