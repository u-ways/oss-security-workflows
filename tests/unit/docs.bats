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
  inputs=$(jq -rn -L "$OSW_LIB" 'include "gate"; fixed_gate_inputs | map("`\(.)`") | (.[:-1] | join(", ")) + " and " + .[-1]')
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
  assert_file_contains "$OSW_REPO_ROOT/docs/REPORTING.md" "| grant, scorecard, zap | None in v1" "\`<file>:<rule>:<line>\`" "\`<commit>:<file>:<rule>:<line>\`"
}

# reference_problems <workflow> <readme>: README reference rows that differ from
# the workflow's descriptions, and inputs, secrets or outputs with no row.
reference_problems() {
  local workflow=$1 readme=$2
  yq -o=json '.on.workflow_call' "$workflow" | jq -r --rawfile readme "$readme" '
    ($readme | split("\n") | map(select(test("^\\| `[A-Za-z0-9_-]+` \\|")))
      | map(capture("^\\| `(?<name>[A-Za-z0-9_-]+)` \\|(?<rest>.*)\\|$"))
      | map({key: .name, value: (.rest | split(" | ") | last | ltrimstr(" ") | rtrimstr(" ") | gsub("\\\\\\|"; "|"))})
      | from_entries) as $rows
    | ((.inputs // {}), (.secrets // {}), (.outputs // {})) | to_entries[]
    | .key as $k
    | if ($rows | has($k) | not) then "\($k) has no row in the README reference"
      elif $rows[$k] != .value.description then "\($k): the README description differs from security.yml"
      else empty end'
}

@test "the README reference tables repeat every description in security.yml word for word" {
  run reference_problems "$OSW_REPO_ROOT/.github/workflows/security.yml" "$OSW_REPO_ROOT/README.md"
  assert_success
  assert_equal "$output" ""
}

@test "changing one input description makes the drift check fail naming the input" {
  yq '.on.workflow_call.inputs["sast-rules"].description = "Something else."' "$OSW_REPO_ROOT/.github/workflows/security.yml" >"$BATS_TEST_TMPDIR/security.yml"
  run reference_problems "$BATS_TEST_TMPDIR/security.yml" "$OSW_REPO_ROOT/README.md"
  assert_equal "$output" "sast-rules: the README description differs from security.yml"
}

@test "the README quick start grants the base permissions and maps every secret explicitly" {
  local block secret
  block=$(sed -n '/^## Quick start/,/^## /p' "$OSW_REPO_ROOT/README.md" | sed -n '/^```yaml/,/^```/p' | head -n 20)
  [[ $block == *"security.yml@"* ]] || fail "the quick start has no call of security.yml"
  for permission in "actions: read" "contents: read" "pull-requests: write" "security-events: write"; do
    [[ $block == *"$permission"* ]] || fail "the quick start does not grant $permission"
  done
  [[ $block == *"    secrets:"* ]] || fail "the quick start does not map secrets explicitly"
  [[ $block != *"secrets: inherit"* ]] || fail "the quick start uses secrets: inherit"
  while IFS= read -r secret; do
    [[ $block == *"$secret: \${{ secrets.$secret }}"* ]] || fail "the quick start does not map $secret"
  done < <(yq -r '.on.workflow_call.secrets | keys | .[]' "$OSW_REPO_ROOT/.github/workflows/security.yml")
}

@test "the FAQ answers whether a repository needs a set-up hook" {
  assert_file_contains "$OSW_REPO_ROOT/docs/FAQ.md" "## Does my repository need a set-up hook?"
}

@test "the README says paths are relative to the repository root and malformed runs-on fails at set-up" {
  assert_text_contains "$OSW_REPO_ROOT/README.md" "is relative to the repository root, never to \`working-directory\`" "a malformed JSON value fails at job set-up"
}

# diagram_problems <diagrams dir>: diagrams that are not XML, or whose PNG was not
# exported from the current .drawio (the .sha256 sidecar differs).
diagram_problems() {
  local diagram
  for diagram in "$1"/*.drawio; do
    yq -p xml -o json '.mxfile.diagram' "$diagram" >/dev/null 2>&1 || echo "$(basename "$diagram") does not parse as XML"
    [[ -f $diagram.png ]] || echo "$(basename "$diagram").png is missing; run just export-diagrams"
    if [[ ! -f $diagram.sha256 || $(sha256sum "$diagram" | cut -d' ' -f1) != "$(<"$diagram.sha256")" ]]; then
      echo "$(basename "$diagram").png is out of date: edit the .drawio, then run just export-diagrams"
    fi
  done
}

@test "every diagram parses as XML and its PNG was exported from the current .drawio" {
  run diagram_problems "$OSW_REPO_ROOT/docs/diagrams"
  assert_equal "$output" ""
  [[ $(yq -p xml -o json '.mxfile.diagram | length' "$OSW_REPO_ROOT/docs/diagrams/security-workflow.drawio") -eq 2 ]]
}

@test "an edit to the .drawio without a new export makes the PNG out of date" {
  cp -r "$OSW_REPO_ROOT/docs/diagrams" "$BATS_TEST_TMPDIR/diagrams"
  sed -i 's/Job graph/Job graph (edited)/' "$BATS_TEST_TMPDIR/diagrams/security-workflow.drawio"
  run diagram_problems "$BATS_TEST_TMPDIR/diagrams"
  assert_output_contains "security-workflow.drawio.png is out of date: edit the .drawio, then run just export-diagrams"
}

@test "the README embeds the diagram and says how to update it" {
  assert_file_contains "$OSW_REPO_ROOT/README.md" "(docs/diagrams/security-workflow.drawio.png)" "then run \`just export-diagrams\`"
}

@test "the README rows of the SBOM outputs mention actions/download-artifact v8" {
  local name row
  for name in sbom-artifact image-sbom-artifact; do
    yq -e ".on.workflow_call.outputs[\"$name\"]" "$OSW_REPO_ROOT/.github/workflows/security.yml" >/dev/null 2>&1 || continue
    row=$(grep -F "| \`$name\` |" "$OSW_REPO_ROOT/README.md")
    [[ $row == *"actions/download-artifact v8"* ]] || fail "the README row for $name does not mention actions/download-artifact v8"
  done
  assert_file_contains "$OSW_REPO_ROOT/docs/FAQ.md" "## How do I download the SBOM?" "actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2"
}

@test "the E2E_TESTS.md Action tests row names every expected failure in the action-tests job" {
  local row id phrase
  row=$(grep -F '| Action tests |' "$OSW_REPO_ROOT/docs/E2E_TESTS.md")
  declare -A phrases=(
    ["gate-breach"]="a gate breach"
    ["duplicate-name"]="a duplicate artifact name"
    ["digest-mismatch"]="a download whose digest differs from its pin"
    ["invalid-image"]="an invalid image reference"
    ["trufflehog-rejected"]="a TruffleHog match its verifier rejects"
    ["zap-early-exit"]="a ZAP target that exits at start-up"
  )
  while IFS= read -r id; do
    phrase=${phrases[$id]:-}
    [[ -n $phrase ]] || fail "action-tests step $id has no phrase here: add it, and name it in the Action tests row of docs/E2E_TESTS.md"
    [[ $row == *"$phrase"* ]] || fail "the Action tests row does not name: $phrase"
  done < <(yq -r '.jobs.action-tests.steps[] | select(.["continue-on-error"] == true) | .id' "$OSW_REPO_ROOT/.github/workflows/ci.yml")
}

@test "E2E_TESTS.md has an expected row for every scan and a row for every e2e job" {
  local label name
  for label in SCA Licences SAST Secrets IaC "Workflow lint" "Container scan" OSV-Scanner CodeQL TruffleHog "ZAP API scan"; do
    grep -qE "^\| $label \| .+ \| .+ \|$" "$OSW_REPO_ROOT/docs/E2E_TESTS.md" || fail "E2E_TESTS.md has no expected row for $label"
  done
  while IFS= read -r name; do
    grep -qF "| $name |" "$OSW_REPO_ROOT/docs/E2E_TESTS.md" || fail "E2E_TESTS.md has no row for the job $name"
  done < <(yq -r '.jobs | to_entries[] | select(.key | test("^e2e-")) | .value.name' "$OSW_REPO_ROOT/.github/workflows/ci.yml")
}

@test "E2E_TESTS.md lists every behaviour verified offline only" {
  local section
  section=$(sed -n '/^## Verified offline only/,/^## /p' "$OSW_REPO_ROOT/docs/E2E_TESTS.md")
  for behaviour in "Private GHCR pulls" "An unavailable dependency graph" "Unavailable Code Scanning" "Comment 403s" \
    "Inconclusive Scorecard checks" "Merge-queue planning" "Fork pull request heads on \`pull_request_target\`" "Self-hosted labels"; do
    [[ $section == *"$behaviour"* ]] || fail "the Verified offline only section does not name: $behaviour"
  done
}

@test "the README and FAQ explain Opengrep's built-in ignore list and the .semgrepignore override" {
  assert_text_contains "$OSW_REPO_ROOT/README.md" "applies its built-in ignore list" "A root \`.semgrepignore\`, even an empty one, replaces that list."
  assert_file_contains "$OSW_REPO_ROOT/docs/FAQ.md" "## Why is my tests/ directory not scanned by SAST?"
  assert_text_contains "$OSW_REPO_ROOT/docs/SAST_RULES.md" "Never copy a rule from a rule set whose licence is not open source."
}

@test "SAST_RULES.md lists every default rule" {
  local id
  while IFS= read -r id; do
    assert_file_contains "$OSW_REPO_ROOT/docs/SAST_RULES.md" "\`$id\`"
  done < <(find "$OSW_ACTIONS/opengrep/rules" -name '*.yaml' -exec basename {} .yaml \;)
}

@test "the README documents the secrets history modes, both fingerprint forms and .gitleaksignore" {
  assert_file_contains "$OSW_REPO_ROOT/README.md" "| \`changes\` (default) |" "| \`full\` |" "| \`none\` |" "\`<file>:<rule>:<line>\`" "\`<commit>:<file>:<rule>:<line>\`" "\`.gitleaksignore\`"
  assert_file_contains "$OSW_REPO_ROOT/docs/FAQ.md" "## How do I exclude a secret that is not one?"
}

@test "the README lists every check in the checkov severity map" {
  local id
  while IFS= read -r id; do
    assert_file_contains "$OSW_REPO_ROOT/README.md" "\`$id\`"
  done < <(jq -r '.checks | keys[]' "$OSW_ACTIONS/checkov/severity-map.json")
  assert_text_contains "$OSW_REPO_ROOT/README.md" "the job writes a notice that the framework was skipped" "\`DL3002\` (the last user is root), which is HIGH"
}

@test "the README says workflow-lint-root, not working-directory, chooses what is linted" {
  assert_text_contains "$OSW_REPO_ROOT/README.md" "\`workflow-lint-root\`, not \`working-directory\`, chooses what both tools lint"
  assert_file_contains "$OSW_REPO_ROOT/.github/workflows/security.yml" "It is independent of working-directory."
}

@test "the README explains scan-before-push, image-counts and the stricter gate for platforms that deny every Critical" {
  assert_file_contains "$OSW_REPO_ROOT/README.md" "## Scanning images" "SCANNED_ID: \${{ needs.security.outputs.image-id }}" "\`container-scan-fail-on: CRITICAL\`"
  assert_text_contains "$OSW_REPO_ROOT/README.md" "\`image-counts\` holds every active finding per severity whatever its fix state"
  assert_file_contains "$OSW_REPO_ROOT/docs/FAQ.md" "## Which image ID do I compare before pushing?"
}

@test "the README documents Scorecard's risk levels and the scheduled self-scan" {
  local check
  while IFS= read -r check; do
    assert_file_contains "$OSW_REPO_ROOT/README.md" "$check"
  done < <(jq -r '.checks | keys[]' "$OSW_ACTIONS/scorecard/risk-map.json")
  assert_text_contains "$OSW_REPO_ROOT/README.md" "runs every Monday at 05:17 UTC"
  assert_text_contains "$OSW_REPO_ROOT/docs/E2E_TESTS.md" "Dependency review and Scorecard are proven at unit level"
}

@test "the releasing and contributing guides cover publishing, the credential, pin-docs and the bootstrap" {
  assert_text_contains "$OSW_REPO_ROOT/docs/RELEASING.md" "just publish-release v1.0.4" "an HTTPS token with the \`workflow\` scope" "just pin-docs" "just pin-versions"
  assert_text_contains "$OSW_REPO_ROOT/docs/CONTRIBUTING.md" "./scripts/install-tools.sh && .tools/bin/just check" "just export-diagrams"
}

@test "the README links the optional scanners guide, which has a section for each optional scanner" {
  local -a headings=("## OSV-Scanner" "## CodeQL" "## TruffleHog" "## ZAP API scan" "## SBOM attestation")
  local heading
  assert_file_contains "$OSW_REPO_ROOT/README.md" "## Optional scanners" "(docs/OPTIONAL_SCANNERS.md)"
  for heading in "${headings[@]}"; do
    assert_file_contains "$OSW_REPO_ROOT/docs/OPTIONAL_SCANNERS.md" "$heading"
  done
}

@test "the CodeQL guide lists the licences on the plan's OSI list and the FAQ explains the skips" {
  local licence
  while IFS= read -r licence; do
    assert_file_contains "$OSW_REPO_ROOT/docs/OPTIONAL_SCANNERS.md" "\`$licence\`"
  done <"$OSW_ACTIONS/plan-scans/osi-licences.txt"
  assert_file_contains "$OSW_REPO_ROOT/docs/FAQ.md" "## Why is CodeQL skipped on my private repository, or rejected for my language?"
  assert_text_contains "$OSW_REPO_ROOT/docs/OPTIONAL_SCANNERS.md" "Turn default setup off"
}

@test "the TruffleHog guide warns that verification contacts issuers, says to revoke, and notes the AGPL-3.0 terms" {
  assert_text_contains "$OSW_REPO_ROOT/docs/OPTIONAL_SCANNERS.md" "Verification sends secrets to their issuers." "revoke or rotate it at its issuer first" "TruffleHog is AGPL-3.0." "No native report is uploaded"
  assert_file_contains "$OSW_REPO_ROOT/docs/FAQ.md" "## Why is TruffleHog off by default?"
}

@test "the ZAP guide and README give the companion template recipe and the isolation model" {
  assert_text_contains "$OSW_REPO_ROOT/docs/OPTIONAL_SCANNERS.md" "so that line is the recipe" "ZAP then reaches every endpoint without credentials" \
    "must listen on \`0.0.0.0\`" "\`zap-container-env\` is not secret." "created with \`--internal\`" "The active scan sends attacks."
  assert_text_contains "$OSW_REPO_ROOT/README.md" "\`zap-container-env: AUTH_ENABLED=false\`; ZAP then reaches every endpoint without credentials"
  assert_file_contains "$OSW_REPO_ROOT/docs/FAQ.md" "## Why does the ZAP API scan need an image and send no credentials?"
}

@test "the README Permissions section has the optional rows and says which jobs inherit id-token: write" {
  local section
  section=$(sed -n '/^## Permissions/,/^## /p' "$OSW_REPO_ROOT/README.md")
  [[ $section == *'| `packages: read` |'* && $section == *'| `attestations: write` |'* ]] || fail "missing optional permission rows"
  row=$(grep -F '| `id-token: write` |' <<<"$section")
  [[ $row == *container-scan* && $row == *zap* ]] || fail "the id-token: write row must name container-scan and zap"
}

@test "the attestation guide gives the permissions and their inheritance, the public log, the verify command and the second-call recipe" {
  assert_text_contains "$OSW_REPO_ROOT/docs/OPTIONAL_SCANNERS.md" "Permissions are inherited." "public Sigstore transparency log" \
    "gh attestation verify" "Scan before push, attest after." "for a multi-arch image, the index digest"
  assert_text_contains "$OSW_REPO_ROOT/README.md" "attests in a second call after the push, with \`image: <repository>@<pushed digest>\` and every default scan off"
}
