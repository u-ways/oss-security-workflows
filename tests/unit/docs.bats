#!/usr/bin/env bats
# Documentation tests: the ADR index, ADR format, and the documents the specs
# require. Checks are functions that take a path, so the failure tests run them
# on modified copies.

load helpers

# adr_index_problems <adr dir>: ADR files missing from the index, index rows that
# link to missing files, and ADRs that break the format rules.
adr_index_problems() {
  local dir=$1 file name link section
  for file in "$dir"/[0-9][0-9][0-9]-*.md; do
    [[ -e $file ]] || continue
    name=$(basename "$file")
    grep -qF "]($name)" "$dir/README.md" || echo "$name is missing from docs/adr/README.md"
    [[ $(wc -l <"$file") -lt 100 ]] || echo "$name has 100 lines or more"
    head -n1 "$file" | grep -qE "^# ADR ${name:0:3}: " || echo "$name does not start with '# ADR ${name:0:3}: '"
    for section in "## Problem Statement" "## Decision" "## Reasons" "## Consequences" "## Related documents"; do
      grep -qxF "$section" "$file" || echo "$name has no '$section' section"
    done
    grep -qE '^\| Status \| Date \| Deciders \|$' "$file" || echo "$name has no header table"
  done
  while IFS= read -r link; do
    [[ -f $dir/$link ]] || echo "docs/adr/README.md links to a missing file: $link"
  done < <(grep -oE '\]\([0-9]{3}-[^)]+\.md\)' "$dir/README.md" | sed -E 's/^\]\(//; s/\)$//')
}

@test "every ADR is in the index, every index row links to an ADR, and every ADR follows the format" {
  run adr_index_problems "$OSW_REPO_ROOT/docs/adr"
  assert_success
  assert_equal "$output" ""
}

@test "the ADR check fails when an ADR is missing from the index" {
  cp -r "$OSW_REPO_ROOT/docs/adr" "$BATS_TEST_TMPDIR/adr"
  grep -v '007-write-action-logic' "$OSW_REPO_ROOT/docs/adr/README.md" >"$BATS_TEST_TMPDIR/adr/README.md"
  run adr_index_problems "$BATS_TEST_TMPDIR/adr"
  assert_output_contains "007-write-action-logic-in-bash-tested-with-bats.md is missing from docs/adr/README.md"
}

@test "the ADR check fails when an index row links to a missing file" {
  cp -r "$OSW_REPO_ROOT/docs/adr" "$BATS_TEST_TMPDIR/adr"
  rm "$BATS_TEST_TMPDIR/adr/002-run-scanners-as-pinned-checksum-verified-binaries.md"
  run adr_index_problems "$BATS_TEST_TMPDIR/adr"
  assert_output_contains "links to a missing file: 002-run-scanners-as-pinned-checksum-verified-binaries.md"
}

@test "the repository documents exist and SECURITY.md links private vulnerability reporting" {
  for file in AGENTS.md SECURITY.md .github/PULL_REQUEST_TEMPLATE.md .github/CODEOWNERS .project-version docs/adr/AGENTS.md; do
    [[ -s $OSW_REPO_ROOT/$file ]] || fail "missing: $file"
  done
  assert_file_contains "$OSW_REPO_ROOT/SECURITY.md" "https://github.com/u-ways/oss-security-workflows/security/advisories/new"
  assert_file_contains "$OSW_REPO_ROOT/.github/PULL_REQUEST_TEMPLATE.md" "## What 💡" "## Why 🤔" "## How 📖" "## Test 🧪"
  assert_file_contains "$OSW_REPO_ROOT/AGENTS.md" "./scripts/install-tools.sh && .tools/bin/just check"
  assert_equal "$(cat "$OSW_REPO_ROOT/.project-version")" "1"
}

@test "REPORTING.md lists the inputs that accept |fixed, as gate.jq does" {
  inputs=$(jq -rn -L "$OSW_LIB" 'include "gate"; fixed_gate_inputs | map("`\(.)`") | join(" and ")')
  assert_text_contains "$OSW_REPO_ROOT/docs/REPORTING.md" "are those whose findings carry fixed-version data: $inputs."
}

@test "REPORTING.md lists every default gate as gate.jq defines it" {
  while IFS=$'\t' read -r input value; do
    if [[ -z $value ]]; then
      assert_file_contains "$OSW_REPO_ROOT/docs/REPORTING.md" "| \`$input\` | empty (report only) |"
    else
      assert_file_contains "$OSW_REPO_ROOT/docs/REPORTING.md" "| \`$input\` | \`${value//|/\\|}\` |"
    fi
  done < <(jq -rn -L "$OSW_LIB" 'include "gate"; default_gates | to_entries[] | [.key, .value] | @tsv')
}

@test "REPORTING.md names the tools without SARIF and both gitleaks fingerprint forms" {
  assert_file_contains "$OSW_REPO_ROOT/docs/REPORTING.md" "| grant, scorecard | None in v1" "\`<file>:<rule>:<line>\`" "\`<commit>:<file>:<rule>:<line>\`"
}
