#!/usr/bin/env bats
# Tests for .github/actions/lib/render.jq: golden Markdown for the summary and
# comment, escaping of hostile values, the 50-row cap and the size limit.

load helpers

ctx='{"label": "SCA", "marker": true, "slug": "", "server_url": "https://github.com", "repository": "u-ways/example", "head_sha": "0123456789abcdef0123456789abcdef01234567", "run_url": "https://github.com/u-ways/example/actions/runs/1", "workflow_sha": "fedcba9876543210fedcba9876543210fedcba98"}'

render() { # render <doc file> [ctx json]
  jq -r -L "$OSW_LIB" --argjson ctx "${2:-$ctx}" 'include "render"; render($ctx)' "$1"
}

@test "a breached gate renders a CAUTION callout, counts, findings and statuses" {
  render "$OSW_SAMPLES/render/breach.json" >"$BATS_TEST_TMPDIR/out.md"
  osw_golden "$BATS_TEST_TMPDIR/out.md" "$OSW_SAMPLES/render/breach.golden.md"
  assert_file_contains "$BATS_TEST_TMPDIR/out.md" "<!-- oss-security-workflows:grype -->" "> [!CAUTION]" "| **blocking** |" "| not blocking |" "excluded until 2027-01-31"
}

@test "report only shows a WARNING and how many findings would breach the default gate" {
  render "$OSW_SAMPLES/render/report-only.json" >"$BATS_TEST_TMPDIR/out.md"
  osw_golden "$BATS_TEST_TMPDIR/out.md" "$OSW_SAMPLES/render/report-only.golden.md"
  assert_file_contains "$BATS_TEST_TMPDIR/out.md" "> [!WARNING]" "Report only: 1 finding would breach the default gate \`HIGH|fixed\`"
}

@test "a hostile title is shown literally and the table keeps its columns" {
  render "$OSW_SAMPLES/render/hostile.json" >"$BATS_TEST_TMPDIR/out.md"
  osw_golden "$BATS_TEST_TMPDIR/out.md" "$OSW_SAMPLES/render/hostile.golden.md"
  refute_file_contains "$BATS_TEST_TMPDIR/out.md" "<img" "javascript:"
  assert_file_contains "$BATS_TEST_TMPDIR/out.md" "&lt;img src=x onerror=alert(1)&gt; \\| &#96;rm -rf&#96; &amp; more second line"
  # Report text forms no link, image or mention.
  refute_file_contains "$BATS_TEST_TMPDIR/out.md" "[docs](" "![p](" "@octocat"
  assert_file_contains "$BATS_TEST_TMPDIR/out.md" "see &#91;docs&#93;(http://evil.example/x) !&#91;p&#93;(http://evil.example/p.png) @&#8203;octocat"
  row=$(grep '^| CRITICAL |' "$BATS_TEST_TMPDIR/out.md")
  # 6 columns: 7 unescaped pipes.
  unescaped=${row//\\|/}
  [[ $(tr -cd '|' <<<"$unescaped" | wc -c) -eq 7 ]]
}

@test "findings link to the pull request head commit" {
  run render "$OSW_SAMPLES/render/hostile.json"
  assert_output_contains "(https://github.com/u-ways/example/blob/0123456789abcdef0123456789abcdef01234567/src/app.py#L12)"
}

@test "an image finding's path is shown inside the image, never linked into the repository" {
  jq '.target = {kind: "image", ref: "ghcr.io/u-ways/example:1"} | .findings[0].location = {path: "app/lib/python3.12/site-packages/PyYAML-5.3.dist-info/METADATA", line: null}
    | .findings[0].package = {name: "pyyaml", version: "5.3", type: "python", purl: null, fixed_in: ["5.3.1"]}' \
    "$OSW_SAMPLES/render/hostile.json" >"$BATS_TEST_TMPDIR/image.json"
  run render "$BATS_TEST_TMPDIR/image.json"
  assert_output_contains "| pyyaml 5.3 · \`app/lib/python3.12/site-packages/PyYAML-5.3.dist-info/METADATA\` |"
  refute_output_contains "/blob/"
}

@test "only excluded findings render a NOTE" {
  run render "$OSW_SAMPLES/render/excluded-only.json"
  assert_output_contains "> [!NOTE]" "No active findings; 1 finding is excluded."
}

@test "no findings render a NOTE and no findings table" {
  run render "$OSW_SAMPLES/render/none.json"
  assert_output_contains "> [!NOTE]" "> No findings."
  refute_output_contains "<details>"
}

@test "the summary has no comment marker" {
  run render "$OSW_SAMPLES/render/none.json" "$(jq -c '.marker = false' <<<"$ctx")"
  refute_output_contains "<!--"
  assert_output_contains "### SCA: grype 0.122.1"
}

@test "the marker carries the slug" {
  run render "$OSW_SAMPLES/render/none.json" "$(jq -c '.slug = "api"' <<<"$ctx")"
  assert_equal "$(head -n1 <<<"$output")" "<!-- oss-security-workflows:grype:api -->"
}

@test "at most 50 rows are shown" {
  jq '.findings = [range(0; 60) as $i | .findings[0] | .id = "CVE-2026-\($i)"]' "$OSW_SAMPLES/render/breach.json" >"$BATS_TEST_TMPDIR/many.json"
  run render "$BATS_TEST_TMPDIR/many.json"
  assert_output_contains "Findings (60, showing up to 50)"
  [[ $(grep -c '^| CRITICAL |' <<<"$output") -eq 50 ]]
}

@test "a body that would pass 60,000 characters is truncated and says so" {
  jq '.findings = [range(0; 60) as $i | .findings[0] | .id = ("&<>" * 70 + "\($i)") | .title = ("&<>" * 70) | .package.name = ("&<>" * 70) | .package.fixed_in = ["&<>" * 70]]' "$OSW_SAMPLES/render/breach.json" >"$BATS_TEST_TMPDIR/big.json"
  run render "$BATS_TEST_TMPDIR/big.json"
  [[ ${#output} -lt 60000 ]]
  assert_output_contains "to stay within GitHub's size limit"
}

@test "an endpoint finding is never excluded by path and renders as text without a link" {
  pre=$(jq -c '.tool = {name: "zap", version: "2.17.0"} | .scan = "zap" | .target = {kind: "image", ref: "e2e-zap-planted.tar"}
    | .findings = [{id: "90020", aliases: ["90020"], rule: "90020", severity: "HIGH", title: "Remote OS Command Injection",
        location: {endpoint: "GET /echo"}, package: null, fixable: true, url: null, excluded: null}]' "$OSW_SAMPLES/render/hostile.json")
  run jq -c -L "$OSW_LIB" 'include "findings"; finalise(["echo", ".oss-security-workflows"]; []; "zap-fail-on"; "HIGH"; "2026-12-01")' <<<"$pre"
  assert_success
  printf '%s\n' "$output" >"$BATS_TEST_TMPDIR/zap.json"
  assert_equal "$(jq -c '[.findings[0].excluded, .gate.breached]' "$BATS_TEST_TMPDIR/zap.json")" '[null,true]'
  assert_equal "$(jq -c -L "$OSW_LIB" 'include "findings"; schema_problems' "$BATS_TEST_TMPDIR/zap.json")" "[]"
  for marker in false true; do
    run render "$BATS_TEST_TMPDIR/zap.json" "$(jq -c --argjson m "$marker" '.marker = $m' <<<"$ctx")"
    assert_output_contains "| HIGH | 90020 | GET /echo | — | Remote OS Command Injection | **blocking** |"
    refute_output_contains "/blob/" "](GET"
  done
}

@test "a malicious package is labelled and blocking in the summary and the comment" {
  for marker in false true; do
    run render "$OSW_SAMPLES/osv-scanner/planted.golden.json" "$(jq -c --argjson m "$marker" '.label = "OSV-Scanner" | .marker = $m' <<<"$ctx")"
    assert_success
    row=$(grep -F '| [MAL-2025-20690](https://osv.dev/vulnerability/MAL-2025-20690) |' <<<"$output")
    [[ $row == '| CRITICAL |'* && $row == *'| Malicious package: flatmap-stream | **blocking** |' ]] ||
      fail "marker $marker: no blocking CRITICAL row titled Malicious package: flatmap-stream in: $output"
  done
  assert_output_contains "<!-- oss-security-workflows:osv-scanner -->" "> [!CAUTION]"
}

@test "code-quality findings are labelled in the summary and the comment, and never block" {
  for marker in false true; do
    run render "$OSW_SAMPLES/codeql/python-quality.golden.json" "$(jq -c --argjson m "$marker" '.label = "CodeQL" | .marker = $m' <<<"$ctx")"
    assert_success
    assert_output_contains "| UNKNOWN | py/unused-import | [util.py:1](https://github.com/u-ways/example/blob/0123456789abcdef0123456789abcdef01234567/util.py#L1) | — | Code quality: Unused import | not blocking |" \
      "3 active findings, none breaching the gate \`HIGH\` (\`codeql-fail-on\`)."
    refute_output_contains "**blocking**" "> [!CAUTION]"
  done
}
