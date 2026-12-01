#!/usr/bin/env bats
# Tests for the syft action's image mode with a stubbed syft that records its
# environment: which registry credentials it sees, the 401 and 403 hints, the
# digests it reports and the config digest cross-check.

load helpers

setup() {
  export RUNNER_TEMP="$BATS_TEST_TMPDIR/runner"
  osw_use_stubs syft
  osw_stub_handler syft <<HANDLER
env | grep -E '^SYFT_REGISTRY_AUTH_' | sort >"$BATS_TEST_TMPDIR/syft.env"
if [[ -n "\${STUB_SYFT_FAIL:-}" ]]; then echo "\$STUB_SYFT_FAIL" >&2; exit 1; fi
for arg in "\$@"; do
  case \$arg in
    syft-json=*) printf '{"source": {"type": "image", "metadata": {"imageID": "sha256:%s", "manifestDigest": "sha256:%s"}}, "artifacts": []}\n' "\$(printf 'c%.0s' {1..64})" "\$(printf 'd%.0s' {1..64})" >"\${arg#syft-json=}" ;;
    cyclonedx-json@1.6=*) echo '{}' >"\${arg#cyclonedx-json@1.6=}" ;;
  esac
done
HANDLER
  config="sha256:$(printf 'c%.0s' {1..64})"
}

scan() { # scan <source> [NAME=value...]
  local source=$1
  shift
  : >"$BATS_TEST_TMPDIR/out"
  osw_run RUNNER_TEMP="$RUNNER_TEMP" GITHUB_OUTPUT="$BATS_TEST_TMPDIR/out" PATH="$PATH" OSW_MODE=image OSW_SOURCE="$source" \
    OSW_IMAGE_REF="${source#registry:}" OSW_ACTOR=octo OSW_TOKEN=job-token "$@" "$OSW_ACTIONS/syft/syft.sh" scan
}

@test "a ghcr.io image without secrets is read with the job token" {
  scan registry:ghcr.io/acme/api:1.2.3
  assert_success
  assert_equal "$(cat "$BATS_TEST_TMPDIR/syft.env")" $'SYFT_REGISTRY_AUTH_AUTHORITY=ghcr.io\nSYFT_REGISTRY_AUTH_PASSWORD=job-token\nSYFT_REGISTRY_AUTH_USERNAME=octo'
}

@test "both secrets are used when set" {
  scan registry:registry.example.test/acme/api:1.2.3 REGISTRY_USERNAME=robot REGISTRY_PASSWORD=pass
  assert_success
  assert_equal "$(cat "$BATS_TEST_TMPDIR/syft.env")" $'SYFT_REGISTRY_AUTH_AUTHORITY=registry.example.test\nSYFT_REGISTRY_AUTH_PASSWORD=pass\nSYFT_REGISTRY_AUTH_USERNAME=robot'
}

@test "only one secret: a warning, and the job token for ghcr.io" {
  scan registry:ghcr.io/acme/api:1.2.3 REGISTRY_USERNAME=robot
  assert_success
  assert_output_contains "::warning title=Security::Only one of REGISTRY_USERNAME and REGISTRY_PASSWORD is set; both are needed, so neither is used."
  assert_file_contains "$BATS_TEST_TMPDIR/syft.env" "SYFT_REGISTRY_AUTH_PASSWORD=job-token"
}

@test "a docker.io image without secrets is read anonymously" {
  scan registry:docker.io/library/alpine:3.22
  assert_success
  assert_equal "$(cat "$BATS_TEST_TMPDIR/syft.env")" ""
}

@test "a 401 or 403 from the registry fails with the packages: read and secrets hint" {
  for answer in "GET https://ghcr.io/v2/acme/api/manifests/1: UNAUTHORIZED (401)" "403 Forbidden: denied"; do
    scan registry:ghcr.io/acme/api:1.2.3 STUB_SYFT_FAIL="$answer"
    assert_failure
    assert_output_contains "grant packages: read to the calling job; for another registry, pass REGISTRY_USERNAME and REGISTRY_PASSWORD"
  done
}

@test "a registry image outputs its manifest digest and config digest, and image SBOM names" {
  scan registry:registry.k8s.io/pause:3.10 OSW_SLUG=api
  assert_success
  assert_equal "$(osw_output_get "$BATS_TEST_TMPDIR/out" image-digest)" "sha256:$(printf 'd%.0s' {1..64})"
  assert_equal "$(osw_output_get "$BATS_TEST_TMPDIR/out" image-config-digest)" "$config"
  assert_equal "$(osw_output_get "$BATS_TEST_TMPDIR/out" sbom-artifact)" syft-image.sbom.api.cdx.json
}

@test "a tar is read without credentials and must agree with resolve-image's config digest" {
  scan docker-archive:/tmp/image.tar OSW_CONFIG_DIGEST="$config"
  assert_success
  assert_equal "$(cat "$BATS_TEST_TMPDIR/syft.env")" ""
  assert_equal "$(osw_output_get "$BATS_TEST_TMPDIR/out" image-digest)" ""
  scan docker-archive:/tmp/image.tar OSW_CONFIG_DIGEST="sha256:$(printf 'e%.0s' {1..64})"
  assert_failure
  assert_output_contains "syft read the config digest $config from the tar, but its metadata names sha256:eeee"
}
