#!/usr/bin/env bash
# Loads the image under test into the runner's Docker daemon, which the ZAP
# scan needs because it runs the image (the container scan never does). A tar
# from image-artifact is loaded with docker load and run by its image ID. A
# registry image is pulled with the credentials lib/registry-auth.sh chooses,
# through a temporary DOCKER_CONFIG directory that is deleted in this same step,
# before any container starts; nothing is written under ~/.docker. The pinned
# ZAP image is pulled anonymously.
#
# Reads:  OSW_SOURCE (docker-archive:<path> or registry:<reference>, from
#         resolve-image), OSW_IMAGE_ID, OSW_IMAGE_REF, REGISTRY_USERNAME,
#         REGISTRY_PASSWORD, OSW_ACTOR, OSW_TOKEN, RUNNER_TEMP.
# Writes: output image (what container.sh runs).
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/image.sh
source "$lib/image.sh"
# shellcheck source=SCRIPTDIR/../lib/registry-auth.sh
source "$lib/registry-auth.sh"
# shellcheck source=SCRIPTDIR/zap-image.sh
source "$script_dir/zap-image.sh"

source=${OSW_SOURCE:?OSW_SOURCE is required}
temp="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/zap"
mkdir -p "$temp"

case $source in
  docker-archive:*)
    tar=${source#docker-archive:}
    docker load -i "$tar" >"$temp/load.log" 2>&1 || {
      cat "$temp/load.log" >&2
      osw_die "docker load could not load the image tar $(basename "$tar")."
    }
    image=${OSW_IMAGE_ID:?OSW_IMAGE_ID is required for a tar}
    ;;
  registry:*)
    ref=${source#registry:}
    host=$(osw_image_registry "$ref")
    config=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw-docker-config.XXXXXX")
    status=0
    {
      osw_registry_auth "$host"
      if [[ $OSW_AUTH_SOURCE != anonymous ]]; then
        printf '%s' "$OSW_AUTH_PASSWORD" | DOCKER_CONFIG=$config docker login "$host" --username "$OSW_AUTH_USERNAME" --password-stdin >"$temp/login.log" 2>&1
      fi
      DOCKER_CONFIG=$config docker pull --quiet "$ref" >"$temp/pull.log" 2>&1
    } || status=$?
    rm -rf "$config"
    if [[ $status != 0 ]]; then
      cat "$temp/login.log" "$temp/pull.log" >&2 2>/dev/null || true
      if osw_registry_denied "$temp/pull.log" || { [[ -f $temp/login.log ]] && osw_registry_denied "$temp/login.log"; }; then
        osw_die "$(osw_registry_denied_hint "the ZAP job" "$ref")" "Security: image"
      fi
      osw_die "docker could not pull $ref."
    fi
    image=$ref
    ;;
  *) osw_die "Unknown image source $source." ;;
esac

zap_image=$(osw_zap_image)
docker pull --quiet "$zap_image" >"$temp/zap-pull.log" 2>&1 || {
  cat "$temp/zap-pull.log" >&2
  osw_die "docker could not pull the pinned ZAP image."
}
osw_output image "$image"
