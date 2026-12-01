#!/usr/bin/env bats
# Static checks of the justfile: just is the only command surface, recipes are
# named [verb]-[noun], tools come from .tools/bin and OpenSpec runs quietly.

load helpers

# check_justfile <file>: prints one line per problem and fails when there is any.
check_justfile() {
  local file=$1 problems=0 name
  grep -qxF 'set shell := ["bash", "-euo", "pipefail", "-c"]' "$file" || {
    echo "missing: set shell := [\"bash\", \"-euo\", \"pipefail\", \"-c\"]"
    problems=1
  }
  grep -qE '^export PATH := justfile_directory\(\) / "\.tools/bin" \+ ":" \+ env_var\("PATH"\)$' "$file" || {
    echo "missing: .tools/bin first on PATH"
    problems=1
  }
  grep -qxF 'export OPENSPEC_TELEMETRY := "0"' "$file" || {
    echo "missing: export OPENSPEC_TELEMETRY := \"0\""
    problems=1
  }
  grep -qxF 'export OPENSPEC_NO_UPDATE_CHECK := "1"' "$file" || {
    echo "missing: export OPENSPEC_NO_UPDATE_CHECK := \"1\""
    problems=1
  }
  grep -A1 -xF 'default:' "$file" | grep -qxF '    @just --list' || {
    echo "missing: default recipe that runs @just --list"
    problems=1
  }
  while IFS= read -r name; do
    case $name in
      default | check) ;;
      *)
        if [[ ! $name =~ ^[a-z]+(-[a-z0-9]+)+$ ]]; then
          echo "recipe not named [verb]-[noun]: $name"
          problems=1
        fi
        ;;
    esac
  done < <(sed -nE 's/^([a-z][a-z0-9-]*)( [^:]*)?:( .*)?$/\1/p' "$file" | grep -vE '^(set|export)$')
  return "$problems"
}

@test "the justfile passes its static checks" {
  run check_justfile "$OSW_REPO_ROOT/justfile"
  assert_success
}

@test "the check fails when OPENSPEC_TELEMETRY is not exported" {
  grep -v 'OPENSPEC_TELEMETRY' "$OSW_REPO_ROOT/justfile" >"$BATS_TEST_TMPDIR/justfile"
  run check_justfile "$BATS_TEST_TMPDIR/justfile"
  assert_failure
  assert_output_contains 'missing: export OPENSPEC_TELEMETRY := "0"'
}

@test "the check fails when OPENSPEC_NO_UPDATE_CHECK is not exported" {
  grep -v 'OPENSPEC_NO_UPDATE_CHECK' "$OSW_REPO_ROOT/justfile" >"$BATS_TEST_TMPDIR/justfile"
  run check_justfile "$BATS_TEST_TMPDIR/justfile"
  assert_failure
  assert_output_contains 'missing: export OPENSPEC_NO_UPDATE_CHECK := "1"'
}

@test "the check fails on a recipe not named [verb]-[noun]" {
  cp "$OSW_REPO_ROOT/justfile" "$BATS_TEST_TMPDIR/justfile"
  printf '\nlint:\n    echo lint\n' >>"$BATS_TEST_TMPDIR/justfile"
  run check_justfile "$BATS_TEST_TMPDIR/justfile"
  assert_failure
  assert_output_contains "recipe not named [verb]-[noun]: lint"
}

@test "every recipe the design names exists" {
  run just --justfile "$OSW_REPO_ROOT/justfile" --summary
  assert_success
  for recipe in install-tools lint-shell format-shell lint-workflows test-unit update-golden \
    check-versions verify-versions pin-versions validate-specs assert-outcome check; do
    [[ " $output " == *" $recipe "* ]] || fail "missing recipe: $recipe"
  done
}

@test "assert-outcome passes on a match and fails on a mismatch" {
  run just --justfile "$OSW_REPO_ROOT/justfile" assert-outcome failure failure
  assert_success
  run just --justfile "$OSW_REPO_ROOT/justfile" assert-outcome success failure
  assert_failure
  assert_output_contains "expected outcome failure, got success"
}

@test "assert-needs passes success and skipped, and fails on failure or cancelled" {
  run just --justfile "$OSW_REPO_ROOT/justfile" assert-needs '{"lint":{"result":"success"},"e2e-attest-pr":{"result":"skipped"}}'
  assert_success
  assert_output_contains "e2e-attest-pr skipped"
  run just --justfile "$OSW_REPO_ROOT/justfile" assert-needs '{"lint":{"result":"success"},"unit":{"result":"failure"},"e2e-zap-planted":{"result":"cancelled"},"e2e-assert":{"result":"skipped"}}'
  assert_failure
  assert_output_contains "::error title=Checks::unit: failure" "::error title=Checks::e2e-zap-planted: cancelled"
  refute_output_contains "e2e-assert: skipped"
}
