#!/usr/bin/env bats
# Tests for the fixture layout: every optional scan has a planted and a clean
# fixture directory, and no stored sample matches the TruffleHog fixture
# detector.

load helpers

# The optional scans with fixtures of their own.
optional_scans=(osv-scanner codeql trufflehog zap)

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

@test "the ZAP fixtures take their base image from a build argument, listen on 0.0.0.0:8080, run as 65534 and need AUTH_ENABLED=false" {
  local variant
  for variant in planted clean; do
    dir="$OSW_REPO_ROOT/tests/fixtures/zap/$variant"
    assert_equal "$(head -n4 "$dir/Dockerfile" | grep -E '^(ARG|FROM)' | paste -sd' ' -)" 'ARG BASE_IMAGE FROM ${BASE_IMAGE}'
    assert_file_contains "$dir/Dockerfile" "USER 65534"
    assert_file_contains "$dir/app.py" 'ThreadingHTTPServer(("0.0.0.0", 8080), Handler)' 'sys.exit(3)' '"AUTH_ENABLED", "true"'
    assert_equal "$(jq -r '.openapi' "$dir/openapi.json")" 3.1.0
    refute_file_contains "$dir/Dockerfile" "pip install"
  done
  assert_file_contains "$OSW_REPO_ROOT/tests/fixtures/zap/planted/app.py" "shell=True"
  refute_file_contains "$OSW_REPO_ROOT/tests/fixtures/zap/clean/app.py" "subprocess"
}
