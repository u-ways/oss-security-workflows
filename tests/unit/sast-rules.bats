#!/usr/bin/env bats
# Tests for the default Opengrep rules: licence and severity metadata, one test
# target per rule, and just test-rules failing on a broken ruleid: line.

load helpers

rules_dir() { printf '%s' "$OSW_ACTIONS/opengrep/rules"; }

@test "there are 23 default rules covering Python, JavaScript and TypeScript, Go and shell" {
  [[ $(find "$(rules_dir)" -name '*.yaml' | wc -l) -eq 23 ]]
  for language in python javascript go bash; do
    [[ -n $(find "$(rules_dir)/$language" -name '*.yaml') ]] || fail "no rules for $language"
  done
}

@test "every rule has MIT metadata, this repository as source, a CWE and a valid security-severity score for its level" {
  local file problems=""
  while IFS= read -r file; do
    problems+=$(yq -o=json '.' "$file" | jq -r -L "$OSW_LIB" --arg f "$(basename "$file")" '
      include "cvss";
      .rules[] |
      (if .metadata.license != "MIT" then "\($f): metadata.license must be MIT" else empty end),
      (if .metadata.source != "https://github.com/u-ways/oss-security-workflows" then "\($f): metadata.source must point at this repository" else empty end),
      (if ((.metadata.cwe // []) | length) == 0 then "\($f): metadata.cwe is missing" else empty end),
      (if (.metadata["security-severity"] | type) != "string" or ((.metadata["security-severity"]) | cvss_valid | not) then "\($f): security-severity must be a score string from 0.1 to 10.0" else empty end),
      (if ({"ERROR": "8.0", "WARNING": "5.5", "INFO": "3.0"}[.severity]) != .metadata["security-severity"] then "\($f): a \(.severity) rule must score \({"ERROR": "8.0", "WARNING": "5.5", "INFO": "3.0"}[.severity])" else empty end),
      (if .id + ".yaml" != $f then "\($f): the file must be named after the rule ID" else empty end)')
  done < <(find "$(rules_dir)" -name '*.yaml' | sort)
  [[ -z $problems ]] || fail "$problems"
}

@test "every rule has exactly one test target with ruleid: and ok: lines" {
  local file language id target
  while IFS= read -r file; do
    language=$(basename "$(dirname "$file")")
    id=$(basename "$file" .yaml)
    target=$(find "$OSW_REPO_ROOT/tests/sast-rules/$language" -name "$id.*")
    [[ $(wc -l <<<"$target") -eq 1 && -n $target ]] || fail "$id needs one target in tests/sast-rules/$language"
    grep -q "ruleid: $id" "$target" || fail "$target has no ruleid: line"
    grep -q "ok: $id" "$target" || fail "$target has no ok: line"
  done < <(find "$(rules_dir)" -name '*.yaml' | sort)
}

@test "just test-rules fails, naming the rule and the line, when a ruleid: line no longer matches" {
  command -v opengrep >/dev/null || fail "opengrep is not installed: run just install-tools"
  mkdir -p "$BATS_TEST_TMPDIR/rules/python" "$BATS_TEST_TMPDIR/targets/python"
  cp "$(rules_dir)/python/python-weak-hash.yaml" "$BATS_TEST_TMPDIR/rules/python/"
  sed 's/hashlib.md5(data)$/hashlib.sha256(data)/' "$OSW_REPO_ROOT/tests/sast-rules/python/python-weak-hash.py" >"$BATS_TEST_TMPDIR/targets/python/python-weak-hash.py"
  osw_run PATH="$PATH" OSW_RULES_DIR="$BATS_TEST_TMPDIR/rules" OSW_RULE_TARGETS_DIR="$BATS_TEST_TMPDIR/targets" "$OSW_REPO_ROOT/scripts/test-rules.sh"
  assert_failure
  assert_output_contains "python-weak-hash" "missed lines: [6]"
}
