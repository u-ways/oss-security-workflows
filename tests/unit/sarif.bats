#!/usr/bin/env bats
# Tests for .github/actions/lib/sarif.jq: derived SARIF, native SARIF marking,
# the upload copy, and equal finding IDs in every golden SARIF and document.

load helpers

# sarif [jq options...] <filter> [file]: jq with sarif.jq included.
sarif() {
  local -a options=()
  while [[ $# -gt 0 && $1 == -* ]]; do
    case $1 in
      --arg | --argjson)
        options+=("$1" "$2" "$3")
        shift 3
        ;;
      *)
        options+=("$1")
        shift
        ;;
    esac
  done
  local filter=$1
  shift
  jq "${options[@]}" -L "$OSW_LIB" "include \"sarif\"; $filter" "$@"
}

@test "a derived SARIF is SARIF 2.1.0 with one result per finding and repository-relative URIs" {
  sarif 'to_sarif' "$OSW_SAMPLES/sarif/derived.golden.json" >"$BATS_TEST_TMPDIR/derived.sarif"
  osw_golden "$BATS_TEST_TMPDIR/derived.sarif" "$OSW_SAMPLES/sarif/derived.golden.sarif"
  run jq -c '[.version, (.runs[0].results | length), [.runs[0].results[].locations[0].physicalLocation.artifactLocation.uri]]' "$BATS_TEST_TMPDIR/derived.sarif"
  assert_equal "$output" '["2.1.0",2,["app/settings.py","tests/fixtures/x.py"]]'
}

@test "excluded findings carry a suppressions entry and stay in the artifact" {
  run sarif -c '.runs[0].results[1].suppressions' <(sarif 'to_sarif' "$OSW_SAMPLES/sarif/derived.golden.json")
  assert_equal "$output" '[{"kind":"external","status":"accepted","justification":"excluded by path tests/fixtures"}]'
}

@test "the upload copy leaves out every suppressed result" {
  run sarif -c 'to_sarif | for_upload | [.runs[0].results[].ruleId]' "$OSW_SAMPLES/sarif/derived.golden.json"
  assert_equal "$output" '["abc:app/settings.py:generic-api-key:5"]'
}

@test "levels and security-severity scores follow the severity" {
  run sarif -c 'to_sarif | [.runs[0].results[0].level, .runs[0].tool.driver.rules[0].properties["security-severity"]]' "$OSW_SAMPLES/sarif/derived.golden.json"
  assert_equal "$output" '["error","9.5"]'
}

@test "native SARIF results under an excluded path or with an excluded rule get suppressions" {
  native='{"runs":[{"results":[
    {"ruleId":"CKV_K8S_16","locations":[{"physicalLocation":{"artifactLocation":{"uri":"deploy/x.yaml"}}}]},
    {"ruleId":"CKV_K8S_19","locations":[{"physicalLocation":{"artifactLocation":{"uri":"tests/fixtures/y.yaml"}}}]},
    {"ruleId":"CKV_K8S_20","locations":[{"physicalLocation":{"artifactLocation":{"uri":"deploy/x.yaml"}}}]}]}]}'
  run sarif -c --argjson p '["tests/fixtures"]' --argjson a '[{"id":"CKV_K8S_20","until":"2027-02-01","reason":"tracked"}]' \
    'mark_native($p; $a) | [.runs[0].results[] | .suppressions[0].justification // null]' <<<"$native"
  assert_equal "$output" '[null,"excluded by path tests/fixtures","excluded until 2027-02-01: tracked"]'
}

@test "native URIs relative to the working directory are rewritten repository-relative" {
  native='{"runs":[{"results":[{"ruleId":"CKV_AWS_24","locations":[{"physicalLocation":{"artifactLocation":{"uri":"main.tf"}}}]}]}]}'
  run sarif -c 'rewrite_uris("tests/fixtures/iac/planted") | .runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri' <<<"$native"
  assert_equal "$output" '"tests/fixtures/iac/planted/main.tf"'
}

@test "every golden SARIF has the same finding IDs as its golden document" {
  local sarif_file doc_file checked=0
  while IFS= read -r sarif_file; do
    doc_file=${sarif_file%.sarif}.json
    [[ -f $doc_file ]] || fail "no golden document beside $sarif_file"
    doc_ids=$(jq -c '[.findings[] | select(.excluded == null or .excluded.by != "inline") | .id] | unique' "$doc_file")
    sarif_ids=$(jq -c -L "$OSW_LIB" 'include "sarif"; sarif_rule_ids' "$sarif_file")
    [[ $doc_ids == "$sarif_ids" ]] || fail "$sarif_file: SARIF IDs $sarif_ids differ from document IDs $doc_ids"
    checked=$((checked + 1))
  done < <(find "$OSW_SAMPLES" -name '*.golden.sarif' | sort)
  [[ $checked -ge 1 ]]
}
