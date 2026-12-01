#!/usr/bin/env bats
# Tests for scripts/versions.sh: the offline check (shape and stray pins) and the
# online verify and pin commands against a stubbed GitHub API.

load helpers

setup() {
  root="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$root/.github/actions/example" "$root/scripts"
  cp "$OSW_REPO_ROOT/versions.json" "$root/versions.json"
  printf '#!/usr/bin/env bash\necho fine\n' >"$root/.github/actions/example/example.sh"
  osw_use_stubs gh curl
  export STUB_CURL_DIR="$BATS_TEST_TMPDIR/assets"
  mkdir -p "$STUB_CURL_DIR"
  # 2026-12-01T00:00:00Z
  now=1795996800
}

versions() {
  osw_run OSW_REPO_ROOT="$root" OSW_VERSIONS_FILE="$root/versions.json" OSW_NOW="$now" \
    "$OSW_REPO_ROOT/scripts/versions.sh" "$@"
}

# gh_release <published_at> <asset> <digest>: the stubbed release API answer.
gh_release() {
  jq -n --arg p "$1" --arg a "$2" --arg d "sha256:$3" \
    '{tag_name: "v1.57.2", published_at: $p, assets: [{name: $a, digest: $d}]}' >"$BATS_TEST_TMPDIR/release.json"
  osw_stub_handler gh <<HANDLER
cat "$BATS_TEST_TMPDIR/release.json"
HANDLER
}

@test "check passes on the repository's versions.json" {
  osw_run "$OSW_REPO_ROOT/scripts/versions.sh" check
  assert_success
  assert_output_contains "versions.json is valid and no pin is written elsewhere."
}

@test "check fails and names the file when a script hard-codes grype_0.122.1" {
  printf 'curl -o x https://example.test/grype_0.122.1_linux_amd64.tar.gz\n' >>"$root/.github/actions/example/example.sh"
  versions check
  assert_failure
  assert_output_contains "$root/.github/actions/example/example.sh:3: grype"
  assert_output_contains "is pinned outside versions.json"
}

@test "check fails when a digest is written outside versions.json" {
  digest=$(jq -r '.tools.syft.sha256' "$root/versions.json")
  printf 'expected=%s\n' "$digest" >"$root/scripts/stray.sh"
  versions check
  assert_failure
  assert_output_contains "$root/scripts/stray.sh:1: syft digest is pinned outside versions.json"
}

@test "check fails when a tool version is written beside its name" {
  printf 'GITLEAKS_VERSION="gitleaks v8.30.1"\n' >"$root/scripts/stray.sh"
  versions check
  assert_failure
  assert_output_contains "stray.sh:1: gitleaks 8.30.1 is pinned outside versions.json"
}

@test "check fails when a capitalised tool name is followed by its pinned version in a comment" {
  version=$(jq -r '.tools.grype.version' "$root/versions.json")
  printf '#!/usr/bin/env bash\n# Grype %s reads the SBOM.\n' "$version" >"$root/scripts/stray.sh"
  versions check
  assert_failure
  assert_output_contains "stray.sh:2: grype $version is pinned outside versions.json"
}

@test "check reads the tool configurations under .github" {
  mkdir -p "$root/.github"
  actionlint=$(jq -r '.tools.actionlint.version' "$root/versions.json")
  zizmor=$(jq -r '.tools.zizmor.version' "$root/versions.json")
  printf '# actionlint %s predates a label.\n' "$actionlint" >"$root/.github/actionlint.yaml"
  printf '# Needed until zizmor %s changes.\n' "$zizmor" >"$root/.github/zizmor.yml"
  versions check
  assert_failure
  assert_output_contains ".github/actionlint.yaml:1: actionlint $actionlint is pinned outside versions.json" ".github/zizmor.yml:1: zizmor $zizmor is pinned outside versions.json"
}

@test "check fails when the e2e image is pinned outside versions.json" {
  mkdir -p "$root/.github/workflows"
  printf 'image: registry.k8s.io/pause:3.10\n' >"$root/.github/workflows/ci.yml"
  versions check
  assert_failure
  assert_output_contains "ci.yml:1: e2e-registry-image image is pinned outside versions.json"
}

@test "check rejects a malformed digest" {
  jq '.tools.syft.sha256 = "abc"' "$root/versions.json" >"$root/v.json" && mv "$root/v.json" "$root/versions.json"
  versions check
  assert_failure
  assert_output_contains "versions.json: syft: sha256 must be 64 lower-case hex characters"
}

@test "verify fails and names the tool and its date when a release is younger than 7 days" {
  digest=$(jq -r '.tools.syft.sha256' "$root/versions.json")
  gh_release "2026-11-30T12:00:00Z" syft_1.57.2_linux_amd64.tar.gz "$digest"
  versions verify syft
  assert_failure
  assert_output_contains "syft: release published 2026-11-30 is 0 day(s) old; pins must be at least 7 days old."
}

@test "verify passes for a release at least 7 days old whose digest matches" {
  digest=$(jq -r '.tools.syft.sha256' "$root/versions.json")
  gh_release "2026-11-16T20:05:41Z" syft_1.57.2_linux_amd64.tar.gz "$digest"
  versions verify syft
  assert_success
  assert_output_contains "ok syft"
  assert_file_contains "$STUB_LOG" "gh api repos/anchore/syft/releases/tags/v1.57.2"
}

@test "verify fails after a version bump without a digest update and says to run just pin-versions" {
  gh_release "2026-11-16T20:05:41Z" syft_1.57.2_linux_amd64.tar.gz "$(printf '%064d' 1)"
  versions verify syft
  assert_failure
  assert_output_contains "syft: versions.json pins" "Run just pin-versions."
}

@test "verify downloads assets GitHub reports no digest for, such as the bats source archive" {
  printf 'bats source\n' >"$STUB_CURL_DIR/v1.14.0.tar.gz"
  digest=$(sha256sum "$STUB_CURL_DIR/v1.14.0.tar.gz" | cut -d' ' -f1)
  jq --arg d "$digest" '.tools.bats.sha256 = $d' "$root/versions.json" >"$root/v.json" && mv "$root/v.json" "$root/versions.json"
  cat >"$BATS_TEST_TMPDIR/release.json" <<'JSON'
{"tag_name": "v1.14.0", "published_at": "2026-07-21T19:55:47Z", "assets": []}
JSON
  osw_stub_handler gh <<HANDLER
cat "$BATS_TEST_TMPDIR/release.json"
HANDLER
  versions verify bats
  assert_success
  assert_file_contains "$STUB_LOG" "curl https://github.com/bats-core/bats-core/archive/refs/tags/v1.14.0.tar.gz"
}

@test "pin writes the release asset digest for the version in the file" {
  new=$(printf 'a%.0s' {1..64})
  gh_release "2026-11-16T20:05:41Z" syft_1.57.2_linux_amd64.tar.gz "$new"
  versions pin syft
  assert_success
  assert_equal "$(jq -r '.tools.syft.sha256' "$root/versions.json")" "$new"
}

# registry_stub <created> [tag digest] [tag created]: a curl stub for the
# registry API: no token needed, the zap tag 2.17.0 naming the tag digest
# (default: the pinned one), and for the pinned digest an index with a
# linux/amd64 manifest whose config was created at <created>. A tag digest
# other than the pinned one is a single-platform manifest created at
# [tag created]. The pinned digest is gone when <created> is "missing".
registry_stub() {
  local pinned tag_digest
  pinned=$(jq -r '.images.zap.digest' "$root/versions.json")
  tag_digest=${2:-$pinned}
  rm -f "$BATS_TEST_TMPDIR/stubbin/curl"
  cat >"$BATS_TEST_TMPDIR/stubbin/curl" <<STUB
#!/usr/bin/env bash
url=""
for arg in "\$@"; do [[ \$arg == https://* ]] && url=\$arg; done
printf 'curl %s\n' "\$url" >>"$STUB_LOG"
case \$url in
  */v2/) printf 'HTTP/2 200\r\n\r\n' ;;
  */manifests/2.17.0) printf 'HTTP/2 200\r\ndocker-content-digest: %s\r\n\r\n' "$tag_digest" ;;
  */manifests/$pinned) [[ $1 != missing ]] || exit 22; printf '{"manifests": [{"digest": "sha256:arm", "platform": {"os": "linux", "architecture": "arm64"}}, {"digest": "sha256:amd", "platform": {"os": "linux", "architecture": "amd64"}}]}' ;;
  */manifests/sha256:amd) printf '{"config": {"digest": "sha256:config"}}' ;;
  */blobs/sha256:config) printf '{"created": "$1"}' ;;
  */manifests/$tag_digest) printf '{"config": {"digest": "sha256:newconfig"}}' ;;
  */blobs/sha256:newconfig) printf '{"created": "${3:-}"}' ;;
  *) exit 22 ;;
esac
STUB
  chmod +x "$BATS_TEST_TMPDIR/stubbin/curl"
}

@test "verify measures an image pin's age from its digest's linux/amd64 image, not its release" {
  # ZAP 2.17.0 was released a year before, but the tag was rebuilt two days ago.
  registry_stub 2026-11-28T00:00:00Z
  versions verify zap
  assert_failure
  assert_output_contains "zap: the image ghcr.io/zaproxy/zaproxy:2.17.0 behind the pinned digest was created 2026-11-28, 2 day(s) ago; pins must be at least 7 days old."
  assert_file_contains "$STUB_LOG" "/manifests/sha256:amd" "/blobs/sha256:config"
  registry_stub 2026-11-03T12:25:54Z
  versions verify zap
  assert_success
  assert_output_contains "ok zap"
  refute_output_contains "::warning"
}

@test "verify passes with a warning naming the new digest when upstream rebuilt the tag after the pin" {
  # The pinned digest is ten days old; upstream rebuilt 2.17.0 yesterday.
  pinned=$(jq -r '.images.zap.digest' "$root/versions.json")
  rebuilt="sha256:$(printf 'c%.0s' {1..64})"
  registry_stub 2026-11-21T00:00:00Z "$rebuilt" 2026-11-30T00:00:00Z
  versions verify zap
  assert_success
  assert_output_contains "::warning title=Versions::zap: upstream rebuilt ghcr.io/zaproxy/zaproxy:2.17.0 as $rebuilt (created 2026-11-30); versions.json keeps $pinned, which still resolves. Run just pin-versions once the new image is 7 days old." \
    "ok zap"
  refute_output_contains "::error"
}

@test "verify fails when the pinned image digest no longer resolves, whatever the tag names" {
  registry_stub missing
  versions verify zap
  assert_failure
  assert_output_contains "zap: could not read the linux/amd64 image behind the pinned digest ghcr.io/zaproxy/zaproxy@$(jq -r '.images.zap.digest' "$root/versions.json"), or its creation date, from its registry."
}

@test "check fails and names the file when a fixture Dockerfile names an image digest" {
  mkdir -p "$root/tests/fixtures/zap/planted" "$root/tests/fixtures/iac/clean"
  printf 'FROM python:3.14-slim@sha256:%s\n' "$(printf 'ab%.0s' {1..32})" >"$root/tests/fixtures/zap/planted/Dockerfile"
  printf 'FROM ubuntu:26.04@sha256:%s\n' "$(printf '0%.0s' {1..64})" >"$root/tests/fixtures/iac/clean/Dockerfile"
  versions check
  assert_failure
  assert_output_contains "$root/tests/fixtures/zap/planted/Dockerfile:1: a fixture Dockerfile names an image digest"
  refute_output_contains "iac/clean/Dockerfile"
}

@test "check fails and names the file when a CodeQL script hard-codes the bundle version" {
  mkdir -p "$root/.github/actions/codeql"
  printf 'tag=codeql-bundle-v%s\n' "$(jq -r '.tools["codeql-bundle"].version' "$root/versions.json")" >"$root/.github/actions/codeql/codeql.sh"
  versions check
  assert_failure
  assert_output_contains "$root/.github/actions/codeql/codeql.sh:1: codeql-bundle"
}
