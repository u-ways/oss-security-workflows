#!/usr/bin/env bats
# Tests for .github/actions/lib/registry-auth.sh: the registry credential choice
# that the syft image SBOM and the ZAP pull share.

load helpers

# choose <host> [NAME=value...]: print source, user name and password.
choose() {
  local host=$1
  shift
  osw_run "$@" bash -c 'source "$1/common.sh"; source "$1/registry-auth.sh"; osw_registry_auth "$2"; printf "%s|%s|%s\n" "$OSW_AUTH_SOURCE" "$OSW_AUTH_USERNAME" "$OSW_AUTH_PASSWORD"' _ "$OSW_LIB" "$host"
}

@test "both secrets are used for any registry" {
  choose registry.example.com REGISTRY_USERNAME=robot REGISTRY_PASSWORD=pw OSW_TOKEN=job
  assert_success
  assert_equal "$output" "secrets|robot|pw"
  choose ghcr.io REGISTRY_USERNAME=robot REGISTRY_PASSWORD=pw OSW_TOKEN=job
  assert_equal "$output" "secrets|robot|pw"
}

@test "one secret alone warns and is not used" {
  choose ghcr.io REGISTRY_USERNAME=robot OSW_TOKEN=job OSW_ACTOR=octo
  assert_output_contains "::warning title=Security::Only one of REGISTRY_USERNAME and REGISTRY_PASSWORD is set" "token|octo|job"
  choose docker.io REGISTRY_PASSWORD=pw OSW_TOKEN=job
  assert_output_contains "anonymous||"
}

@test "ghcr.io without secrets uses the job token" {
  choose ghcr.io OSW_TOKEN=job OSW_ACTOR=octo
  assert_equal "$output" "token|octo|job"
}

@test "another registry without secrets is read anonymously" {
  choose docker.io OSW_TOKEN=job
  assert_equal "$output" "anonymous||"
  choose ghcr.io
  assert_equal "$output" "anonymous||"
}

@test "a refusal in a registry log gets the packages: read and secrets hint" {
  printf 'GET https://ghcr.io/v2/: 403 Forbidden\n' >"$BATS_TEST_TMPDIR/log"
  run bash -c 'source "$1/registry-auth.sh"; osw_registry_denied "$2" && osw_registry_denied_hint zap ghcr.io/acme/api:1' _ "$OSW_LIB" "$BATS_TEST_TMPDIR/log"
  assert_success
  assert_output_contains "grant packages: read to the calling job" "pass REGISTRY_USERNAME and REGISTRY_PASSWORD"
}
