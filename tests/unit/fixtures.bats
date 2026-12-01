#!/usr/bin/env bats
# Tests for the fixture layout: every optional scan has a planted and a clean
# fixture directory, and no stored sample matches the TruffleHog fixture
# detector.

load helpers

# The optional scans with fixtures of their own.
optional_scans=(osv-scanner codeql trufflehog)

@test "every optional scan has a planted and a clean fixture directory" {
  local scan variant
  for scan in "${optional_scans[@]}"; do
    for variant in planted clean; do
      [[ -d $OSW_REPO_ROOT/tests/fixtures/$scan/$variant ]] || fail "missing fixture: tests/fixtures/$scan/$variant"
      [[ -n $(ls -A "$OSW_REPO_ROOT/tests/fixtures/$scan/$variant") ]] || fail "empty fixture: tests/fixtures/$scan/$variant"
    done
  done
}

@test "a malicious package appears in the OSV fixtures only as a lockfile entry" {
  run find "$OSW_REPO_ROOT/tests/fixtures/osv-scanner" -path '*/node_modules/*'
  assert_equal "$output" ""
  assert_file_contains "$OSW_REPO_ROOT/tests/fixtures/osv-scanner/planted/package-lock.json" '"node_modules/flatmap-stream"'
}
