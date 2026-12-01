# shellcheck shell=bash
# The pinned ZAP image, read from versions.json only (images.zap). Source it
# after common.sh; it defines functions only.
#
# Reads: OSW_VERSIONS_FILE (default: versions.json at the repository root).

# osw_zap_image: print <image>:<version>@<digest> of the pinned ZAP image.
osw_zap_image() {
  local file=${OSW_VERSIONS_FILE:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)/versions.json}
  jq -er '.images.zap | select(.image and .version and .digest) | "\(.image):\(.version)@\(.digest)"' "$file" 2>/dev/null ||
    osw_die "versions.json has no complete images.zap entry."
}
