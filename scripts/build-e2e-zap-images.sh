#!/usr/bin/env bash
# Builds the ZAP API scan fixtures from the base image pinned in versions.json
# (images.e2e-zap-base), passed as the BASE_IMAGE build argument so no fixture
# Dockerfile names a digest, and saves each image with docker save for the e2e
# calls, the gate test and the action test.
#
# Reads:  OSW_E2E_IMAGES_DIR (default: .render/e2e-images), GITHUB_OUTPUT (optional).
# Writes: <dir>/e2e-zap-planted.tar and <dir>/e2e-zap-clean.tar; outputs
#         planted-tar and clean-tar.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
dir=${OSW_E2E_IMAGES_DIR:-$repo_root/.render/e2e-images}
out=${GITHUB_OUTPUT:-/dev/stdout}
mkdir -p "$dir"

base=$(jq -er '.images["e2e-zap-base"] | "\(.image):\(.version)@\(.digest)"' "$repo_root/versions.json")
for variant in planted clean; do
  tag="osw-e2e/zap-$variant:e2e"
  docker build -q --build-arg "BASE_IMAGE=$base" -t "$tag" "$repo_root/tests/fixtures/zap/$variant" >/dev/null
  docker save -o "$dir/e2e-zap-$variant.tar" "$tag"
  echo "Built $tag: $(docker image inspect --format '{{.Id}}' "$tag")"
  printf '%s-tar=%s\n' "$variant" "$dir/e2e-zap-$variant.tar" >>"$out"
done
