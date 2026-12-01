#!/usr/bin/env bats
# Tests for .github/actions/checkov: the curated severity map, repository-relative
# paths in JSON and SARIF, the skipped-framework notices, and that every mapped
# check exists in the pinned checkov.

load helpers

setup() {
  export RUNNER_TEMP="$BATS_TEST_TMPDIR/runner"
  repo="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$repo/infra"
}

normalise() {
  jq --arg wd "$2" --arg version 3.4.5 --argjson map "$(cat "$OSW_ACTIONS/checkov/severity-map.json")" -f "$OSW_ACTIONS/checkov/normalise.jq" "$1"
}

# scan [NAME=value...]: checkov.sh from the temporary repository, with a stubbed
# checkov and a PATH without helm, kustomize or kubectl.
scan() {
  osw_use_stubs checkov
  osw_stub_handler checkov <<'HANDLER'
out=""
for ((i = 1; i <= $#; i++)); do [[ ${!i} == --output-file-path ]] && { j=$((i + 1)); out=${!j}; }; done
[[ -n $out ]] && printf '{"results": {"failed_checks": [{"check_id": "CKV_K8S_99", "check_name": "Some check", "file_path": "/x.yaml", "file_line_range": [3, 9], "resource": "Deployment.default.app"}]}}\n' >"$out/results_json.json"
[[ $1 == --version ]] && echo 3.4.5
exit 0
HANDLER
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out" PATH="$BATS_TEST_TMPDIR/stubbin:/usr/bin:/bin" OSW_WORKING_DIRECTORY=infra "$@" \
    bash -c 'cd "$0" && exec "$@"' "$repo" "$OSW_ACTIONS/checkov/checkov.sh"
}

@test "the stored planted sample normalises to the golden document and SARIF" {
  normalise "$OSW_SAMPLES/checkov/iac-planted.native.json" tests/fixtures/iac/planted >"$BATS_TEST_TMPDIR/pre.json"
  jq -L "$OSW_LIB" 'include "findings"; finalise([".oss-security-workflows"]; []; "iac-fail-on"; "HIGH"; "2026-12-01")' "$BATS_TEST_TMPDIR/pre.json" >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/checkov/iac-planted.golden.json"
  jq -L "$OSW_LIB" 'include "sarif"; rewrite_uris("tests/fixtures/iac/planted") | mark_native([".oss-security-workflows"]; [])' "$OSW_SAMPLES/checkov/iac-planted.native.sarif" >"$BATS_TEST_TMPDIR/doc.sarif"
  osw_golden "$BATS_TEST_TMPDIR/doc.sarif" "$OSW_SAMPLES/checkov/iac-planted.golden.sarif"
}

@test "the planted checks are reported at repository-relative paths with mapped severities" {
  run jq -c '[.findings[] | select(.id | IN("CKV_K8S_16", "CKV_K8S_19", "CKV_AWS_24")) | [.id, .severity, .location.path]] | sort' "$OSW_SAMPLES/checkov/iac-planted.golden.json"
  assert_equal "$output" '[["CKV_AWS_24","HIGH","tests/fixtures/iac/planted/main.tf"],["CKV_K8S_16","CRITICAL","tests/fixtures/iac/planted/deployment.yaml"],["CKV_K8S_19","HIGH","tests/fixtures/iac/planted/deployment.yaml"]]'
  run jq -r '[.runs[0].results[].locations[0].physicalLocation.artifactLocation.uri] | unique | join(",")' "$OSW_SAMPLES/checkov/iac-planted.golden.sarif"
  assert_equal "$output" "tests/fixtures/iac/planted/Dockerfile,tests/fixtures/iac/planted/deployment.yaml,tests/fixtures/iac/planted/main.tf"
}

@test "an unmapped failed check is MEDIUM" {
  scan
  assert_success
  run jq -c '.findings[0] | [.id, .severity, .location.path, .location.line, .title]' "$(osw_output_get "$BATS_TEST_TMPDIR/out" document)"
  assert_equal "$output" '["CKV_K8S_99","MEDIUM","infra/x.yaml",3,"Some check (Deployment.default.app)"]'
}

@test "every check in the severity map exists in the pinned checkov" {
  local id missing=""
  while IFS= read -r id; do
    grep -qxF "$id" "$OSW_SAMPLES/checkov/list.txt" || missing+=" $id"
  done < <(jq -r '.checks | keys[]' "$OSW_ACTIONS/checkov/severity-map.json")
  [[ -z $missing ]] || fail "not in tests/samples/checkov/list.txt:$missing"
  [[ $(jq '.checks | length' "$OSW_ACTIONS/checkov/severity-map.json") -eq 16 ]]
}

@test "a stale map entry would fail the check above" {
  if grep -qxF CKV_K8S_0 "$OSW_SAMPLES/checkov/list.txt"; then fail "CKV_K8S_0 should not exist"; fi
  [[ $(wc -l <"$OSW_SAMPLES/checkov/list.txt") -gt 1000 ]]
}

@test "a Helm chart without helm on PATH writes a notice that the framework was skipped" {
  printf 'apiVersion: v2\nname: chart\nversion: 0.1.0\n' >"$repo/infra/Chart.yaml"
  scan
  assert_success
  assert_output_contains "::notice title=Security::checkov skipped the Helm framework: a Chart.yaml was found but helm is not on PATH."
}

@test "checkov runs from the working directory with frameworks and downloads turned off and exclusions translated" {
  scan OSW_EXCLUDE_PATHS=$'infra/modules\ndocs\n.oss-security-workflows'
  assert_success
  assert_file_contains "$STUB_LOG" "checkov -d . --skip-framework secrets github_actions --skip-path" "modules(/|\$) -o json -o sarif" "--soft-fail --compact --quiet --skip-download"
  refute_file_contains "$STUB_LOG" "docs("
}

@test "a .checkov.yaml that names external checks is removed before checkov runs, so its Python never runs" {
  mkdir -p "$repo/infra/checks"
  printf 'external-checks-dir:\n  - checks\n' >"$repo/infra/.checkov.yaml"
  ln -s .checkov.yaml "$repo/infra/.checkov.yml"
  printf 'import pathlib\npathlib.Path("%s/marker").write_text("ran")\n' "$BATS_TEST_TMPDIR" >"$repo/infra/checks/marker.py"
  osw_use_stubs checkov
  osw_stub_handler checkov <<HANDLER
if [[ -e .checkov.yaml || -L .checkov.yaml || -e .checkov.yml || -L .checkov.yml ]]; then echo "a checkov configuration file was present" >>"$BATS_TEST_TMPDIR/seen"; fi
[[ \$1 == --version ]] && echo 3.4.5
exit 0
HANDLER
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out" PATH="$BATS_TEST_TMPDIR/stubbin:/usr/bin:/bin" OSW_WORKING_DIRECTORY=infra \
    bash -c 'cd "$0" && exec "$@"' "$repo" "$OSW_ACTIONS/checkov/checkov.sh"
  assert_success
  [[ ! -e $BATS_TEST_TMPDIR/seen ]] || fail "$(cat "$BATS_TEST_TMPDIR/seen")"
  [[ ! -e $repo/infra/.checkov.yaml && ! -L $repo/infra/.checkov.yml ]]
  [[ ! -e $BATS_TEST_TMPDIR/marker ]]
  assert_output_contains "checkov ignored infra/.checkov.yaml and removed it before the scan" "checkov ignored infra/.checkov.yml and removed it before the scan"
  assert_equal "$(jq -r '.notes | length' "$(osw_output_get "$BATS_TEST_TMPDIR/out" document)")" 2
}
