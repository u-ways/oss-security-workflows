#!/usr/bin/env bats
# Tests for .github/actions/lib/install-tool.sh: digest and version checks, the
# Linux x86-64 guard and every archive layout, against a stubbed curl.

load helpers

setup() {
  osw_use_stubs curl uname
  export STUB_CURL_DIR="$BATS_TEST_TMPDIR/assets"
  mkdir -p "$STUB_CURL_DIR" "$BATS_TEST_TMPDIR/build"
  bin="$BATS_TEST_TMPDIR/bin"
  versions="$BATS_TEST_TMPDIR/versions.json"
}

# make_binary <path> <version>: a fake tool that prints its version.
make_binary() {
  mkdir -p "$(dirname "$1")"
  printf '#!/usr/bin/env bash\necho "faketool %s"\n' "$2" >"$1"
  chmod +x "$1"
}

# write_versions <name> <json entry without sha256> <asset file>
write_versions() {
  local name=$1 entry=$2 asset=$3 digest
  digest=$(sha256sum "$STUB_CURL_DIR/$asset" | cut -d' ' -f1)
  jq -n --arg n "$name" --argjson e "$entry" --arg d "$digest" \
    '{tools: {($n): ($e + {sha256: $d})}}' >"$versions"
}

install() {
  osw_run OSW_VERSIONS_FILE="$versions" RUNNER_TEMP="$BATS_TEST_TMPDIR/tmp" "$@" \
    "$OSW_LIB/install-tool.sh" faketool "$bin"
}

entry() {
  jq -nc --arg asset "$1" --arg path "${2:-}" '{
    role: "scanner", repository: "example/faketool", version: "1.2.3",
    asset: $asset, binary: "faketool", "version-command": ["faketool", "--version"]
  } + (if $path == "" then {} else {"archive-path": $path} end)'
}

@test "installs a binary from a .tar.gz archive and checks its version" {
  make_binary "$BATS_TEST_TMPDIR/build/faketool" 1.2.3
  tar -czf "$STUB_CURL_DIR/faketool_1.2.3_linux_amd64.tar.gz" -C "$BATS_TEST_TMPDIR/build" faketool
  write_versions faketool "$(entry 'faketool_{version}_linux_amd64.tar.gz')" faketool_1.2.3_linux_amd64.tar.gz
  install
  assert_success
  assert_output_contains "Installed faketool 1.2.3"
  run "$bin/faketool"
  assert_equal "$output" "faketool 1.2.3"
  assert_file_contains "$STUB_LOG" "https://github.com/example/faketool/releases/download/v1.2.3/faketool_1.2.3_linux_amd64.tar.gz"
}

@test "installs a binary from a .tar.xz archive with an archive path" {
  make_binary "$BATS_TEST_TMPDIR/build/faketool-v1.2.3/faketool" 1.2.3
  tar -cJf "$STUB_CURL_DIR/faketool.tar.xz" -C "$BATS_TEST_TMPDIR/build" faketool-v1.2.3
  write_versions faketool "$(entry faketool.tar.xz 'faketool-v{version}/faketool')" faketool.tar.xz
  install
  assert_success
  run "$bin/faketool"
  assert_equal "$output" "faketool 1.2.3"
}

@test "installs a binary from a .zip archive" {
  make_binary "$BATS_TEST_TMPDIR/build/dist/faketool" 1.2.3
  (cd "$BATS_TEST_TMPDIR/build" && zip -qr "$STUB_CURL_DIR/faketool.zip" dist)
  write_versions faketool "$(entry faketool.zip dist/faketool)" faketool.zip
  install
  assert_success
  run "$bin/faketool"
  assert_equal "$output" "faketool 1.2.3"
}

@test "installs a bare binary asset" {
  make_binary "$STUB_CURL_DIR/faketool-linux-x86_64" 1.2.3
  write_versions faketool "$(entry faketool-linux-x86_64)" faketool-linux-x86_64
  install
  assert_success
  [[ -x $bin/faketool ]]
}

@test "a digest mismatch fails, names the tool and both digests, and never runs the binary" {
  printf '#!/usr/bin/env bash\ntouch "%s"\necho faketool 1.2.3\n' "$BATS_TEST_TMPDIR/ran" >"$STUB_CURL_DIR/faketool-linux-x86_64"
  chmod +x "$STUB_CURL_DIR/faketool-linux-x86_64"
  write_versions faketool "$(entry faketool-linux-x86_64)" faketool-linux-x86_64
  actual=$(jq -r '.tools.faketool.sha256' "$versions")
  wrong=$(printf '%064d' 0)
  jq --arg d "$wrong" '.tools.faketool.sha256 = $d' "$versions" >"$versions.tmp" && mv "$versions.tmp" "$versions"
  install
  assert_failure
  assert_output_contains "::error title=Security::SHA-256 mismatch for faketool 1.2.3" "$wrong" "$actual" "faketool was not run"
  [[ ! -e $bin/faketool ]]
  [[ ! -e $BATS_TEST_TMPDIR/ran ]]
}

@test "a binary that reports another version fails" {
  make_binary "$STUB_CURL_DIR/faketool-linux-x86_64" 9.9.9
  write_versions faketool "$(entry faketool-linux-x86_64)" faketool-linux-x86_64
  install
  assert_failure
  assert_output_contains "faketool reports a version other than the pinned 1.2.3"
  [[ ! -e $bin/faketool ]]
}

@test "refuses to run on a runner that is not Linux x86-64" {
  make_binary "$STUB_CURL_DIR/faketool-linux-x86_64" 1.2.3
  write_versions faketool "$(entry faketool-linux-x86_64)" faketool-linux-x86_64
  install STUB_UNAME_M=aarch64
  assert_failure
  assert_output_contains "Only Linux x86-64 runners are supported in v1"
  [[ $(osw_count_lines "curl " "$STUB_LOG") -eq 0 ]]
}

@test "refuses macOS runners" {
  make_binary "$STUB_CURL_DIR/faketool-linux-x86_64" 1.2.3
  write_versions faketool "$(entry faketool-linux-x86_64)" faketool-linux-x86_64
  install STUB_UNAME_S=Darwin
  assert_failure
  assert_output_contains "Only Linux x86-64 runners are supported in v1; this runner is Darwin x86_64."
}

@test "downloads again on every call: nothing is reused from a cache" {
  make_binary "$STUB_CURL_DIR/faketool-linux-x86_64" 1.2.3
  write_versions faketool "$(entry faketool-linux-x86_64)" faketool-linux-x86_64
  install
  assert_success
  install
  assert_success
  [[ $(osw_count_lines "curl " "$STUB_LOG") -eq 2 ]]
}

@test "appends the bin directory to GITHUB_PATH" {
  make_binary "$STUB_CURL_DIR/faketool-linux-x86_64" 1.2.3
  write_versions faketool "$(entry faketool-linux-x86_64)" faketool-linux-x86_64
  install GITHUB_PATH="$BATS_TEST_TMPDIR/path"
  assert_success
  assert_equal "$(cat "$BATS_TEST_TMPDIR/path")" "$bin"
}

@test "an unknown tool fails with its name" {
  jq -n '{tools: {}}' >"$versions"
  install
  assert_failure
  assert_output_contains "versions.json has no tool named faketool."
}

@test "a failed download fails with the URL" {
  jq -n --argjson e "$(entry missing-asset)" '{tools: {faketool: ($e + {sha256: ("0" * 64)})}}' >"$versions"
  install
  assert_failure
  assert_output_contains "Could not download faketool 1.2.3 from https://github.com/example/faketool/releases/download/v1.2.3/missing-asset."
}

@test "setup-tools installs every named tool, separated by spaces or new lines, into RUNNER_TEMP/osw/bin by default" {
  make_binary "$BATS_TEST_TMPDIR/build/faketool" 1.2.3
  tar -czf "$STUB_CURL_DIR/faketool_1.2.3_linux_amd64.tar.gz" -C "$BATS_TEST_TMPDIR/build" faketool
  write_versions faketool "$(entry 'faketool_{version}_linux_amd64.tar.gz')" faketool_1.2.3_linux_amd64.tar.gz
  jq '.tools.othertool = (.tools.faketool | .binary = "faketool")' "$versions" >"$versions.new" && mv "$versions.new" "$versions"
  osw_run OSW_VERSIONS_FILE="$versions" RUNNER_TEMP="$BATS_TEST_TMPDIR/tmp" OSW_TOOLS=$'faketool\n othertool' OSW_BIN_DIR= \
    "$OSW_ACTIONS/setup-tools/setup-tools.sh"
  assert_success
  assert_output_contains "Installed faketool 1.2.3 into $BATS_TEST_TMPDIR/tmp/osw/bin" "Installed othertool 1.2.3 into $BATS_TEST_TMPDIR/tmp/osw/bin"
  run "$BATS_TEST_TMPDIR/tmp/osw/bin/faketool"
  assert_equal "$output" "faketool 1.2.3"
}

@test "the codeql-bundle handler extracts a .tar.zst tree and writes a wrapper that runs the launcher by its real path" {
  mkdir -p "$BATS_TEST_TMPDIR/build/codeql/tools"
  # The launcher prints the directory it runs from, as the real launcher finds its distribution.
  printf '#!/usr/bin/env bash\nif [[ $1 == version ]]; then echo 1.2.3; else cd "$(dirname "$(readlink -f "$0")")" && pwd; fi\n' >"$BATS_TEST_TMPDIR/build/codeql/codeql"
  chmod +x "$BATS_TEST_TMPDIR/build/codeql/codeql"
  tar --zstd -cf "$STUB_CURL_DIR/codeql-bundle-linux64.tar.zst" -C "$BATS_TEST_TMPDIR/build" codeql
  entry=$(jq -nc '{role: "scanner", repository: "github/codeql-action", version: "1.2.3", tag: "codeql-bundle-v{version}",
    asset: "codeql-bundle-linux64.tar.zst", install: "codeql-bundle", binary: "faketool", "version-command": ["faketool", "version", "--format=terse"]}')
  write_versions faketool "$entry" codeql-bundle-linux64.tar.zst
  install
  assert_success
  assert_file_contains "$STUB_LOG" "https://github.com/github/codeql-action/releases/download/codeql-bundle-v1.2.3/codeql-bundle-linux64.tar.zst"
  [[ ! -L $bin/faketool ]] || fail "the wrapper must not be a symlink"
  assert_equal "$(wc -l <"$bin/faketool")" 2
  run "$bin/faketool" where
  assert_equal "$output" "$(dirname "$bin")/codeql-bundle-1.2.3/codeql"
}

@test "the pinned OSV-Scanner and TruffleHog entries use the bare-binary and archive handlers" {
  run jq -r '.tools["osv-scanner"] | [.asset, (.install // "base")] | join(" ")' "$OSW_REPO_ROOT/versions.json"
  assert_equal "$output" "osv-scanner_linux_amd64 base"
  run jq -r '.tools.trufflehog | [.asset, (.install // "base")] | join(" ")' "$OSW_REPO_ROOT/versions.json"
  assert_equal "$output" "trufflehog_{version}_linux_amd64.tar.gz base"
}
