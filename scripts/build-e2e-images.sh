#!/usr/bin/env bash
# Builds the container-scan fixtures with a default `docker build` (so BuildKit
# attaches its provenance attestation, as most callers' builds do), saves each
# image with `docker save`, and reports each image's ID and the pinned registry
# image for the e2e calls.
#
# Reads:  OSW_E2E_IMAGES_DIR (default: .render/e2e-images), GITHUB_OUTPUT (optional).
# Writes: <dir>/e2e-image-planted.tar and <dir>/e2e-image-clean.tar; outputs
#         planted-id, clean-id, planted-tar, clean-tar and registry-image.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
dir=${OSW_E2E_IMAGES_DIR:-$repo_root/.render/e2e-images}
out=${GITHUB_OUTPUT:-/dev/stdout}
mkdir -p "$dir"

for variant in planted clean; do
  tag="osw-e2e/$variant:e2e"
  docker build -q -t "$tag" "$repo_root/tests/fixtures/container-scan/$variant" >/dev/null
  docker save -o "$dir/e2e-image-$variant.tar" "$tag"
  id=$(docker image inspect --format '{{.Id}}' "$tag")
  echo "Built $tag: $id"
  printf '%s-id=%s\n%s-tar=%s\n' "$variant" "$id" "$variant" "$dir/e2e-image-$variant.tar" >>"$out"
done
registry_image=$(jq -r '.images["e2e-registry-image"] | "\(.image):\(.version)@\(.digest)"' "$repo_root/versions.json")
printf 'registry-image=%s\n' "$registry_image" >>"$out"
