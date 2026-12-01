#!/usr/bin/env bats
# Tests for .github/actions/codeql: language detection over scratch
# repositories, the rendered configuration, the per-language runs with a stubbed
# codeql, and the normaliser against the stored CodeQL SARIF and golden files.

load helpers

setup() {
  export GIT_CONFIG_GLOBAL="$BATS_TEST_TMPDIR/gitconfig"
  git config --global user.email fixture@example.test
  git config --global user.name fixture
  git config --global commit.gpgsign false
  repo="$BATS_TEST_TMPDIR/repo"
  git init -q "$repo"
  out="$BATS_TEST_TMPDIR/output"
  summary="$BATS_TEST_TMPDIR/summary"
  : >"$out"
  : >"$summary"
}

# track <path...>: add empty tracked files.
track() {
  local path
  for path in "$@"; do
    mkdir -p "$repo/$(dirname "$path")"
    : >"$repo/$path"
  done
  git -C "$repo" add -A
}

languages() { # languages [NAME=value...]
  osw_run GITHUB_OUTPUT="$out" GITHUB_STEP_SUMMARY="$summary" GIT_CONFIG_GLOBAL="$GIT_CONFIG_GLOBAL" "$@" \
    bash -c 'cd "$0" && exec "$1"' "$repo" "$OSW_ACTIONS/codeql/languages.sh"
}

@test "Python and Go sources: python is analysed and go is skipped because it needs a build" {
  track app/main.py cmd/tool/main.go
  languages
  assert_success
  assert_equal "$(osw_output_get "$out" languages)" python
  assert_output_contains "::warning title=Security: codeql::CodeQL skipped go: it needs a build, which this workflow does not run."
}

@test "JavaScript only under an excluded prefix is left out" {
  track app/main.py tests/fixtures/web/index.js
  languages OSW_EXCLUDE_PATHS=$'tests/fixtures\n.oss-security-workflows'
  assert_equal "$(osw_output_get "$out" languages)" python
}

@test "Java only is skipped with a warning and nothing is analysed" {
  track src/Main.java build.gradle
  languages
  assert_success
  assert_equal "$(osw_output_get "$out" languages)" ""
  assert_output_contains "CodeQL skipped java-kotlin: its extraction runs repository build tooling (Gradle or Maven, dotnet restore or build.rs)" \
    "::notice title=Security: codeql::CodeQL found no supported language in ., so it analysed nothing."
  assert_file_contains "$summary" "CodeQL found no supported language in \`.\`."
}

@test "no accepted language: a notice and a summary line; workflows alone do not select actions" {
  track README.md .github/workflows/ci.yml
  languages
  assert_equal "$(osw_output_get "$out" languages)" ""
  assert_output_contains "CodeQL found no supported language"
}

@test "detection is limited to the working directory, and every accepted extension maps to its language" {
  track services/api/a.ts services/api/b.rb services/api/c.cpp services/api/d.pyi other/e.py
  languages OSW_WORKING_DIRECTORY=services/api
  assert_equal "$(osw_output_get "$out" languages)" "c-cpp javascript-typescript python ruby"
}

@test "listed languages are used as given" {
  track app/main.py
  languages OSW_LANGUAGES="actions, python"
  assert_equal "$(osw_output_get "$out" languages)" "actions python"
}

@test "the configuration limits analysis to the working directory and ignores every exclude-paths prefix" {
  osw_run OSW_WORKING_DIRECTORY=services/api OSW_EXCLUDE_PATHS=$'services/api/tests\n.oss-security-workflows' "$OSW_ACTIONS/codeql/codeql.sh" config
  assert_success
  assert_equal "$output" $'paths:\n  - "services/api"\npaths-ignore:\n  - "services/api/tests/**"\n  - ".oss-security-workflows/**"'
  osw_run "$OSW_ACTIONS/codeql/codeql.sh" config
  assert_equal "$output" $'paths-ignore:\n  - ".oss-security-workflows/**"'
}

@test "paths starting with @ are quoted, so the configuration stays valid YAML with the same entries" {
  osw_run OSW_WORKING_DIRECTORY=@scope/pkg OSW_EXCLUDE_PATHS=$'@generated\n.oss-security-workflows' "$OSW_ACTIONS/codeql/codeql.sh" config
  assert_success
  printf '%s\n' "$output" >"$BATS_TEST_TMPDIR/config.yml"
  assert_equal "$(yq -o=json -I=0 '.' "$BATS_TEST_TMPDIR/config.yml")" \
    '{"paths":["@scope/pkg"],"paths-ignore":["@generated/**",".oss-security-workflows/**"]}'
}

# scan [NAME=value...]: codeql.sh scan with a stub codeql that exits 32 for
# languages listed in STUB_NO_SOURCE and writes one run per analysed language.
scan() {
  osw_use_stubs codeql
  osw_stub_handler codeql <<'HANDLER'
case "$1 $2" in
  "version --format=terse") echo 2.27.6 ;;
  "database create")
    lang=""; for a in "$@"; do [[ $a == --language=* ]] && lang=${a#--language=}; done
    [[ " ${STUB_NO_SOURCE:-} " == *" $lang "* ]] && { echo "CodeQL detected code written in Python but not any written in $lang" >&2; exit 32; }
    exit 0 ;;
  "database analyze")
    output="" category=""
    for a in "$@"; do
      case $a in --output=*) output=${a#--output=} ;; --sarif-category=*) category=${a#--sarif-category=} ;; esac
    done
    jq -n --arg c "$category/" '{"$schema": "https://json.schemastore.org/sarif-2.1.0.json", version: "2.1.0", runs: [{tool: {driver: {name: "CodeQL", rules: []}}, automationDetails: {id: $c}, results: []}]}' >"$output" ;;
esac
HANDLER
  osw_run RUNNER_TEMP="$BATS_TEST_TMPDIR/runner" GITHUB_OUTPUT="$out" GITHUB_STEP_SUMMARY="$summary" GITHUB_WORKSPACE="$repo" \
    PATH="$PATH" STUB_LOG="$STUB_LOG" STUB_CODEQL_HANDLER="$STUB_CODEQL_HANDLER" "$@" "$OSW_ACTIONS/codeql/codeql.sh" scan
}

@test "a listed language without sources is skipped with a note and the others continue" {
  scan OSW_LANGUAGES="python ruby" STUB_NO_SOURCE=ruby
  assert_success
  assert_output_contains "::notice title=Security: codeql::CodeQL found no ruby source code in ., so it skipped ruby."
  assert_equal "$(jq -c '[.runs[].automationDetails.id]' "$(osw_output_get "$out" sarif)")" '["codeql/language:python/"]'
  assert_equal "$(jq -r '.notes[0]' "$(osw_output_get "$out" document)")" "CodeQL found no ruby source code in ., so it skipped ruby."
  assert_equal "$(osw_output_get "$out" sarif-mode)" native
  assert_file_contains "$STUB_LOG" "codeql database create $BATS_TEST_TMPDIR/runner/osw/codeql/db/python --language=python --build-mode=none --source-root=$repo"
  assert_file_contains "$STUB_LOG" "codeql/python-queries:codeql-suites/python-code-scanning.qls"
}

@test "two languages give one SARIF with one run per language, each with its slugged category" {
  scan OSW_LANGUAGES="python javascript-typescript" OSW_SLUG=api OSW_QUERY_SUITE=security-extended
  assert_success
  assert_equal "$(jq -c '[.runs[].automationDetails.id]' "$(osw_output_get "$out" sarif)")" '["codeql-api/language:python/","codeql-api/language:javascript-typescript/"]'
  assert_file_contains "$STUB_LOG" "codeql/python-queries:codeql-suites/python-security-extended.qls" "codeql/javascript-queries:codeql-suites/javascript-security-extended.qls"
}

@test "any other database failure is a scanner error, and nothing to analyse writes no SARIF upload" {
  osw_use_stubs codeql
  osw_stub_handler codeql <<<'exit 2'
  osw_run RUNNER_TEMP="$BATS_TEST_TMPDIR/runner" GITHUB_OUTPUT="$out" GITHUB_WORKSPACE="$repo" PATH="$PATH" \
    STUB_CODEQL_HANDLER="$STUB_CODEQL_HANDLER" OSW_LANGUAGES=python "$OSW_ACTIONS/codeql/codeql.sh" scan
  assert_failure
  assert_output_contains "CodeQL could not create the python database (exit code 2). This is a scanner error, not a finding."
  : >"$out"
  # Nothing to analyse: the bundle is not installed, so codeql is not on PATH.
  osw_run RUNNER_TEMP="$BATS_TEST_TMPDIR/runner" GITHUB_OUTPUT="$out" GITHUB_WORKSPACE="$repo" PATH="${PATH#"$BATS_TEST_TMPDIR/stubbin:"}" \
    OSW_LANGUAGES="" "$OSW_ACTIONS/codeql/codeql.sh" scan
  assert_success
  assert_equal "$(osw_output_get "$out" sarif-mode)" none
  assert_equal "$(jq -c '[(.findings | length), .tool.version]' "$(osw_output_get "$out" document)")" '[0,"2.27.6"]'
}

normalise() { # normalise <sample> <ref>
  jq -L "$OSW_LIB" --arg ref "$2" --arg version 2.27.6 -f "$OSW_ACTIONS/codeql/normalise.jq" "$OSW_SAMPLES/codeql/$1.native.sarif"
}

finalise() { # finalise <document> <fail-on> [prefixes json]
  jq -L "$OSW_LIB" --arg fail "$2" --argjson prefixes "${3:-[\".oss-security-workflows\"]}" \
    'include "findings"; finalise($prefixes; []; "codeql-fail-on"; $fail; "2026-12-01")' "$1"
}

@test "the stored SARIF samples normalise to their golden documents" {
  local sample
  for sample in python-planted actions-planted python-quality; do
    normalise "$sample" . >"$BATS_TEST_TMPDIR/pre.json"
    finalise "$BATS_TEST_TMPDIR/pre.json" HIGH >"$BATS_TEST_TMPDIR/doc.json"
    osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/codeql/$sample.golden.json"
    run jq -r -L "$OSW_LIB" 'include "findings"; schema_problems[]' "$BATS_TEST_TMPDIR/doc.json"
    assert_equal "$output" ""
    # The SARIF rule IDs equal the document IDs.
    assert_equal "$(jq -c '[.findings[].id] | unique' "$BATS_TEST_TMPDIR/doc.json")" "$(jq -c '[.runs[].results[].ruleId] | unique' "$OSW_SAMPLES/codeql/$sample.native.sarif")"
  done
}

@test "the planted injection is CRITICAL (security severity 9.8) at its repository-relative path and breaches the default gate" {
  assert_equal "$(jq -c '.findings[] | [.id, .severity, .location.path, .location.line]' "$OSW_SAMPLES/codeql/python-planted.golden.json")" \
    '["py/command-line-injection","CRITICAL","tests/fixtures/codeql/planted/app.py",13]'
  assert_equal "$(jq -c '.gate.breached' "$OSW_SAMPLES/codeql/python-planted.golden.json")" true
}

@test "results without a security severity are code-quality findings that never gate" {
  assert_equal "$(jq -c '[.findings[] | [.severity, (.title | startswith("Code quality: "))]] | unique' "$OSW_SAMPLES/codeql/python-quality.golden.json")" '[["UNKNOWN",true]]'
  normalise python-quality . >"$BATS_TEST_TMPDIR/pre.json"
  assert_equal "$(finalise "$BATS_TEST_TMPDIR/pre.json" LOW | jq -c '.gate.breached')" false
}

@test "rules are resolved from the extensions when a result names a toolComponent, and by rule ID otherwise" {
  jq '.runs[0].tool.extensions[0].rules = [.runs[0].tool.driver.rules[19] | .properties["security-severity"] = "5.0"]
    | .runs[0].results[0].rule = {id: "py/command-line-injection", index: 0, toolComponent: {index: 0}}' \
    "$OSW_SAMPLES/codeql/python-planted.native.sarif" >"$BATS_TEST_TMPDIR/ext.sarif"
  run jq -r -L "$OSW_LIB" --arg ref . --arg version x -f "$OSW_ACTIONS/codeql/normalise.jq" "$BATS_TEST_TMPDIR/ext.sarif"
  assert_equal "$(jq -r '.findings[0].severity' <<<"$output")" MEDIUM
  jq 'del(.runs[0].results[0].rule, .runs[0].results[0].ruleIndex)' "$OSW_SAMPLES/codeql/python-planted.native.sarif" >"$BATS_TEST_TMPDIR/id.sarif"
  run jq -r -L "$OSW_LIB" --arg ref . --arg version x -f "$OSW_ACTIONS/codeql/normalise.jq" "$BATS_TEST_TMPDIR/id.sarif"
  assert_equal "$(jq -r '.findings[0].severity' <<<"$output")" CRITICAL
}

@test "an excluded rule and an excluded fixture path do not breach the gate" {
  normalise python-planted . >"$BATS_TEST_TMPDIR/pre.json"
  run jq -c -L "$OSW_LIB" 'include "findings"; finalise([".oss-security-workflows"]; [{"id": "py/command-line-injection", "until": "2026-12-31", "reason": ""}]; "codeql-fail-on"; "HIGH"; "2026-12-01") | [.findings[0].excluded.by, .gate.breached]' "$BATS_TEST_TMPDIR/pre.json"
  assert_equal "$output" '["exclusion",false]'
  assert_equal "$(finalise "$BATS_TEST_TMPDIR/pre.json" HIGH '["tests/fixtures"]' | jq -c '[.findings[0].excluded.by, .gate.breached]')" '["path",false]'
}
