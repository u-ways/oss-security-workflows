#!/usr/bin/env bats
# Tests for .github/actions/resolve-image: reference validation, and image
# identity from stored docker save metadata for every layout (containerd index
# with an attestation, containerd single manifest, classic with blobs, classic
# legacy) and a two-image tar. The metadata comes from spike S3.

load helpers

setup() {
  artifacts="$BATS_TEST_TMPDIR/artifact"
  mkdir -p "$artifacts"
  out="$BATS_TEST_TMPDIR/out"
}

# pack <layout>: a tar of the stored metadata, with entries named as docker save names them.
pack() {
  local dir="$OSW_SAMPLES/resolve-image/$1"
  mapfile -t entries < <(cd "$dir" && ls -A)
  tar -cf "$artifacts/image.tar" -C "$dir" "${entries[@]}"
}

inspect() {
  : >"$out"
  osw_run GITHUB_OUTPUT="$out" OSW_IMAGE_ARTIFACT=e2e-image.tar OSW_ARTIFACT_DIR="$artifacts" "$@" "$OSW_ACTIONS/resolve-image/resolve-image.sh" inspect
}

validate() {
  : >"$out"
  osw_run GITHUB_OUTPUT="$out" "$@" "$OSW_ACTIONS/resolve-image/resolve-image.sh" validate
}

@test "containerd store with an attestation: image-id is the index digest, and it counts one image" {
  pack containerd-index
  inspect
  assert_success
  assert_equal "$(osw_output_get "$out" image-id)" sha256:8fa33576dac5d1032a4a9b0849c0d6bd79963991fca0c9ba220506b720ec5861
  assert_equal "$(osw_output_get "$out" image-config-digest)" sha256:9fe0538882c51f8dacae7fc3dbd1d82dffab5271835181e0f012b9ba5393f96c
  assert_equal "$(osw_output_get "$out" source)" "docker-archive:$artifacts/image.tar"
}

@test "containerd store without attestations: image-id is the single manifest's digest" {
  pack containerd-manifest
  inspect
  assert_success
  assert_equal "$(osw_output_get "$out" image-id)" sha256:4574e1f3427df2264db7bed81bd9f0c351d303a664fcc440b0f05927c31112da
  assert_equal "$(osw_output_get "$out" image-config-digest)" sha256:9fe0538882c51f8dacae7fc3dbd1d82dffab5271835181e0f012b9ba5393f96c
}

@test "classic store with blobs and index.json: image-id and the config digest are both the config digest" {
  pack classic-blobs
  inspect
  assert_success
  assert_equal "$(osw_output_get "$out" image-id)" sha256:bf2c16a5135f21c0d5785438129abbed2f542da867bb12b4385a229b78b1185b
  assert_equal "$(osw_output_get "$out" image-config-digest)" sha256:bf2c16a5135f21c0d5785438129abbed2f542da867bb12b4385a229b78b1185b
}

@test "classic legacy layout: image-id and the config digest are both the config digest" {
  pack classic-legacy
  inspect
  assert_success
  assert_equal "$(osw_output_get "$out" image-id)" sha256:6fce38035df9a318aa7ef7326d3063ef04e7fef9d8cc512df956ed53c18dc4e5
  assert_equal "$(osw_output_get "$out" image-config-digest)" sha256:6fce38035df9a318aa7ef7326d3063ef04e7fef9d8cc512df956ed53c18dc4e5
}

@test "a tar with two images fails, saying one image per call is supported" {
  pack two-images
  inspect
  assert_failure
  assert_output_contains "holds 2 images; one image per call is supported"
}

@test "an artifact with two tars, or none, fails" {
  pack containerd-manifest
  cp "$artifacts/image.tar" "$artifacts/other.tar"
  inspect
  assert_failure
  assert_output_contains "must hold exactly one .tar written by docker save; it holds 2."
}

@test "a tag inside the tar must match the image input" {
  pack containerd-manifest
  inspect OSW_IMAGE=osw-e2e/planted:noattest
  assert_success
  inspect OSW_IMAGE=osw-e2e/planted:other
  assert_failure
  assert_output_contains "does not hold the tag osw-e2e/planted:other; it holds osw-e2e/planted:noattest."
}

@test "an image without a tag or digest fails at the action level, saying latest is never assumed" {
  validate OSW_IMAGE=ghcr.io/acme/api
  assert_failure
  assert_output_contains "::error title=Security: image::image \"ghcr.io/acme/api\" has no tag or digest; the workflow never assumes latest"
}

@test "an upper-case owner is lower-cased with a notice, and a registry image has no image-id" {
  validate OSW_IMAGE=ghcr.io/Acme/api:1.2.3
  assert_success
  assert_output_contains '::notice title=Security: image::image "ghcr.io/Acme/api:1.2.3" was normalised to "ghcr.io/acme/api:1.2.3"'
  assert_equal "$(osw_output_get "$out" image-ref)" ghcr.io/acme/api:1.2.3
  assert_equal "$(osw_output_get "$out" source)" registry:ghcr.io/acme/api:1.2.3
  assert_equal "$(osw_output_get "$out" image-id)" ""
}

@test "a digest with an image artifact fails, naming both inputs" {
  validate OSW_IMAGE="ghcr.io/acme/api@sha256:$(printf 'a%.0s' {1..64})" OSW_IMAGE_ARTIFACT=api.tar
  assert_failure
  assert_output_contains "image and image-artifact conflict"
}
