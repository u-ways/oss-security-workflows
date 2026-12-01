#!/usr/bin/env bats
# Tests for the syft action: the normaliser on the stored sample, and the
# licence lookups seen by a stubbed syft.

load helpers

setup() {
  osw_use_stubs syft
  export RUNNER_TEMP="$BATS_TEST_TMPDIR/runner"
  repo="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$repo/app" "$RUNNER_TEMP"
  printf '{"name": "app", "private": true}\n' >"$repo/app/package.json"
  osw_stub_handler syft <<HANDLER
env | grep -E '^SYFT_' | sort >"$BATS_TEST_TMPDIR/syft.env"
for arg in "\$@"; do
  case \$arg in
    syft-json=*) printf '{"artifacts": [{"name": "app", "version": "1.0.0", "type": "npm", "locations": [{"path": "/package.json"}]}]}\n' >"\${arg#syft-json=}" ;;
    cyclonedx-json@1.6=*) printf '{"bomFormat": "CycloneDX"}\n' >"\${arg#cyclonedx-json@1.6=}" ;;
  esac
done
HANDLER
}

# scan [NAME=value...]: run the syft action script from the temporary repository.
scan() {
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out" PATH="$PATH" OSW_WORKING_DIRECTORY=app "$@" \
    bash -c 'cd "$0" && exec "$@"' "$repo" "$OSW_ACTIONS/syft/syft.sh" scan
}

@test "the normaliser strips syft's leading / and prefixes the working directory" {
  jq --arg wd tests/fixtures/sca/planted -f "$OSW_ACTIONS/syft/normalise.jq" "$OSW_SAMPLES/syft/sca-planted.native.json" >"$BATS_TEST_TMPDIR/packages.json"
  osw_golden "$BATS_TEST_TMPDIR/packages.json" "$OSW_SAMPLES/syft/sca-planted.golden.json"
  run jq -r '.packages[] | select(.name == "pyyaml") | .locations[0]' "$BATS_TEST_TMPDIR/packages.json"
  assert_equal "$output" tests/fixtures/sca/planted/requirements.txt
}

@test "with licences off, syft makes no licence lookups" {
  scan OSW_LICENCES=false
  assert_success
  refute_file_contains "$BATS_TEST_TMPDIR/syft.env" "SEARCH_REMOTE_LICENSES"
  assert_file_contains "$STUB_LOG" "syft scan dir:app -c $RUNNER_TEMP/osw/config/syft.yaml -q -o syft-json="
}

@test "a .syft.yaml in the repository is never loaded and a notice names it" {
  printf 'exclude:\n  - "**"\n' >"$repo/.syft.yaml"
  scan OSW_LICENCES=false GITHUB_STEP_SUMMARY="$BATS_TEST_TMPDIR/summary"
  assert_success
  assert_file_contains "$STUB_LOG" "syft scan dir:app -c $RUNNER_TEMP/osw/config/syft.yaml "
  [[ $RUNNER_TEMP/osw/config/syft.yaml != "$repo"/* ]]
  assert_equal "$(tr -d '[:space:]' <"$RUNNER_TEMP/osw/config/syft.yaml")" ""
  assert_output_contains "::notice title=Security::syft ignored .syft.yaml: configuration files in the scanned repository are never loaded."
  assert_file_contains "$BATS_TEST_TMPDIR/summary" "syft ignored \`.syft.yaml\`"
}

@test "with licences on, syft looks up Python, JavaScript and Go licences" {
  scan OSW_LICENCES=true
  assert_success
  assert_file_contains "$BATS_TEST_TMPDIR/syft.env" "SYFT_PYTHON_SEARCH_REMOTE_LICENSES=true" "SYFT_JAVASCRIPT_SEARCH_REMOTE_LICENSES=true" "SYFT_GOLANG_SEARCH_REMOTE_LICENSES=true"
}

@test "exclusions under the working directory reach syft relative to it" {
  scan OSW_EXCLUDE_PATHS=$'app/tests\ndocs\n.oss-security-workflows'
  assert_success
  assert_file_contains "$STUB_LOG" "--exclude ./tests/**"
  refute_file_contains "$STUB_LOG" "docs"
}

@test "SBOM artifacts take the slug and are registered" {
  scan OSW_SLUG=api
  assert_success
  assert_equal "$(cat "$RUNNER_TEMP/osw/artifact-names")" $'syft.sbom.api.cdx.json\nsyft.sbom.api.syft.json'
  assert_equal "$(osw_output_get "$BATS_TEST_TMPDIR/out" sbom-artifact)" syft.sbom.api.cdx.json
}

@test "a missing working directory fails naming it" {
  scan OSW_WORKING_DIRECTORY=missing
  assert_failure
  assert_output_contains "working-directory missing does not exist in the repository."
}
