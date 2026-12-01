#!/usr/bin/env bats
# Runs the pinned gitleaks, offline, through the gitleaks action script on
# temporary repositories: a secret added then deleted within a pull request, and
# a caller's .gitleaks.toml rule. Secret values are generated per test and never
# committed.

load helpers

setup() {
  command -v gitleaks >/dev/null || fail "gitleaks is not installed: run just install-tools"
  export GIT_CONFIG_GLOBAL="$BATS_TEST_TMPDIR/gitconfig"
  git config --global user.email fixture@example.test
  git config --global user.name fixture
  git config --global commit.gpgsign false
  git config --global init.defaultBranch main
  repo="$BATS_TEST_TMPDIR/repo"
  git init -q "$repo"
  secret=$(new_secret) || fail "no random value was reported as a generic API key"
}

# new_secret: a random value that the pinned gitleaks reports as generic-api-key.
# The rule skips some random values (all letters, or holding a stopword such as
# "rust"), so values are drawn until a probe scan reports one.
new_secret() {
  local value probe="$BATS_TEST_TMPDIR/probe" _
  mkdir -p "$probe"
  for _ in {1..20}; do
    value="k9$(LC_ALL=C tr -dc 'BCDFGHJKLMNPQRSTVWXZbcdfghjkmnpqrstvwxz0-9' </dev/urandom | head -c 30)"
    printf 'api_key = "%s"\n' "$value" >"$probe/settings.py"
    gitleaks dir "$probe" --redact --exit-code 0 --no-banner --log-level error --report-format json --report-path "$probe/report.json" >/dev/null 2>&1 || continue
    if [[ $(jq '[.[] | select(.RuleID == "generic-api-key")] | length' "$probe/report.json") -eq 1 ]]; then
      printf '%s\n' "$value"
      return 0
    fi
  done
  return 1
}

scan() {
  osw_run GIT_CONFIG_GLOBAL="$GIT_CONFIG_GLOBAL" RUNNER_TEMP="$BATS_TEST_TMPDIR/runner" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out" PATH="$PATH" "$@" \
    bash -c 'cd "$0" && exec "$@"' "$repo" "$OSW_ACTIONS/gitleaks/gitleaks.sh" scan
}

@test "a secret added and then removed in a pull request is reported with the commit that added it" {
  printf 'base\n' >"$repo/README.md"
  git -C "$repo" add -A && git -C "$repo" commit -qm base
  base=$(git -C "$repo" rev-parse HEAD)
  printf 'api_key = "%s"\n' "$secret" >"$repo/settings.py"
  git -C "$repo" add -A && git -C "$repo" commit -qm "add settings"
  added=$(git -C "$repo" rev-parse HEAD)
  git -C "$repo" rm -q settings.py && git -C "$repo" commit -qm "remove settings"
  head=$(git -C "$repo" rev-parse HEAD)
  printf '{"pull_request": {"number": 1, "base": {"sha": "%s"}, "head": {"sha": "%s"}}}\n' "$base" "$head" >"$BATS_TEST_TMPDIR/event.json"
  scan OSW_EVENT_NAME=pull_request OSW_EVENT_PATH="$BATS_TEST_TMPDIR/event.json"
  assert_success
  document=$(osw_output_get "$BATS_TEST_TMPDIR/out" document)
  assert_equal "$(jq -r '.findings[0].id' "$document")" "$added:settings.py:generic-api-key:1"
  assert_equal "$(jq -r '.findings | length' "$document")" 1
  refute_file_contains "$document" "$secret"
  refute_file_contains "$(osw_output_get "$BATS_TEST_TMPDIR/out" native)" "$secret"
}

@test "a secret whose line a later commit moved is one finding that a working-tree exclusion of the new line covers" {
  printf 'base\n' >"$repo/README.md"
  git -C "$repo" add -A && git -C "$repo" commit -qm base
  base=$(git -C "$repo" rev-parse HEAD)
  printf 'api_key = "%s"\n' "$secret" >"$repo/settings.py"
  git -C "$repo" add -A && git -C "$repo" commit -qm "add settings"
  added=$(git -C "$repo" rev-parse HEAD)
  { printf 'import os\n\n# settings\n' && cat "$repo/settings.py"; } >"$repo/settings.new" && mv "$repo/settings.new" "$repo/settings.py"
  git -C "$repo" add -A && git -C "$repo" commit -qm "move the key down"
  head=$(git -C "$repo" rev-parse HEAD)
  printf '{"pull_request": {"number": 1, "base": {"sha": "%s"}, "head": {"sha": "%s"}}}\n' "$base" "$head" >"$BATS_TEST_TMPDIR/event.json"
  scan OSW_EVENT_NAME=pull_request OSW_EVENT_PATH="$BATS_TEST_TMPDIR/event.json"
  assert_success
  document=$(osw_output_get "$BATS_TEST_TMPDIR/out" document)
  assert_equal "$(jq -c '[(.findings | length), .findings[0].id, .findings[0].aliases]' "$document")" \
    "[1,\"$added:settings.py:generic-api-key:1\",[\"settings.py:generic-api-key:1\",\"settings.py:generic-api-key:4\"]]"
  run jq -c -L "$OSW_LIB" 'include "findings"; finalise([]; [{"id": "settings.py:generic-api-key:4", "until": "2027-01-01", "reason": ""}]; "secrets-fail-on"; "HIGH"; "2026-12-01") | [.findings[0].excluded.by, .gate.breached]' "$document"
  assert_equal "$output" '["exclusion",false]'
  refute_file_contains "$document" "$secret"
}

@test "the same value on another line stays a finding of its own" {
  printf 'base\n' >"$repo/README.md"
  printf 'api_key = "%s"\n' "$secret" >"$repo/old.py"
  git -C "$repo" add -A && git -C "$repo" commit -qm base
  base=$(git -C "$repo" rev-parse HEAD)
  printf 'api_key = "%s"\n' "$secret" >"$repo/new.py"
  printf '\n\napi_key = "%s"\n' "$secret" >>"$repo/old.py"
  git -C "$repo" add -A && git -C "$repo" commit -qm "copy the key"
  head=$(git -C "$repo" rev-parse HEAD)
  printf '{"pull_request": {"number": 1, "base": {"sha": "%s"}, "head": {"sha": "%s"}}}\n' "$base" "$head" >"$BATS_TEST_TMPDIR/event.json"
  scan OSW_EVENT_NAME=pull_request OSW_EVENT_PATH="$BATS_TEST_TMPDIR/event.json"
  assert_success
  document=$(osw_output_get "$BATS_TEST_TMPDIR/out" document)
  assert_equal "$(jq -c '[.findings[] | [.location.path, .location.line]] | sort' "$document")" '[["new.py",1],["old.py",1],["old.py",4]]'
}

@test "a caller's .gitleaks.toml rule for acme_ tokens is used" {
  token="acme_$(LC_ALL=C tr -dc 'a-z0-9' </dev/urandom | head -c 24)"
  cat >"$repo/.gitleaks.toml" <<'TOML'
[extend]
useDefault = true

[[rules]]
id = "acme-token"
description = "ACME API token"
regex = '''acme_[a-z0-9]{24}'''
keywords = ["acme_"]
TOML
  printf 'token = "%s"\n' "$token" >"$repo/config.txt"
  scan OSW_HISTORY=none
  assert_success
  document=$(osw_output_get "$BATS_TEST_TMPDIR/out" document)
  assert_equal "$(jq -r '[.findings[].rule] | unique | join(",")' "$document")" acme-token
  refute_file_contains "$document" "$token"
}

@test "exclude-paths entries are allowlisted in the generated configuration" {
  mkdir -p "$repo/tests/fixtures"
  printf 'api_key = "%s"\n' "$secret" >"$repo/tests/fixtures/settings.py"
  printf 'api_key = "%s"\n' "$secret" >"$repo/app.py"
  scan OSW_HISTORY=none OSW_EXCLUDE_PATHS=$'tests/fixtures\n.oss-security-workflows'
  assert_success
  assert_equal "$(jq -r '[.findings[].location.path] | join(",")' "$(osw_output_get "$BATS_TEST_TMPDIR/out" document)")" app.py
}
