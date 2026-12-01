#!/usr/bin/env bash
# Resolves the one image a container scan reads: validates the reference (a tag,
# a sha256 digest or both; never an implied latest; repository names
# lower-cased), and for a same-run tar checks that the artifact holds exactly one
# .tar with exactly one image, then works out its identity from the metadata
# alone (no layer is extracted, nothing is loaded into Docker):
#
#   image-id             what `docker image inspect --format '{{.Id}}'` reports after
#                        `docker load` of the tar under the store that wrote it: the
#                        digest of the descriptor index.json names for the image when
#                        the tar has index.json and no legacy `repositories` file
#                        (containerd store; spike S3), else the config digest
#                        (classic store, both <hex>.json and blobs/sha256 layouts).
#   image-config-digest  the platform image's config digest, whatever the store.
#
# Attestation manifests (platform unknown/unknown, or the annotation
# vnd.docker.reference.type: attestation-manifest) are not images.
#
# Usage: resolve-image.sh validate | inspect
#
# Reads:  OSW_IMAGE, OSW_IMAGE_ARTIFACT, OSW_ARTIFACT_DIR (inspect), RUNNER_TEMP.
# Writes: outputs image-ref, source, image-id, image-config-digest, tar.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/image.sh
source "$lib/image.sh"

image=${OSW_IMAGE:-}
artifact=${OSW_IMAGE_ARTIFACT:-}

cmd_validate() {
  local normalised=""
  if [[ -z $image && -z $artifact ]]; then
    osw_die "Neither image nor image-artifact is set: there is no image to scan." "Security: image"
  fi
  if [[ -n $image ]]; then
    normalised=$(osw_image_normalise "$image") || osw_die "image \"$image\" $normalised." "Security: image"
    [[ $normalised == "$image" ]] || osw_notice "image \"$image\" was normalised to \"$normalised\" (repository names are lower-case)." "Security: image"
    if [[ -n $artifact && $normalised == *@* ]]; then
      osw_die "image and image-artifact conflict: with image-artifact, image names a tag inside the tar and must not carry a digest." "Security: image"
    fi
  fi
  osw_output image-ref "$normalised"
  if [[ -z $artifact ]]; then
    osw_output source "registry:$normalised"
    osw_output image-id ""
    osw_output image-config-digest ""
  fi
}

# digest_of <path in tar>: "sha256:<hex>" from blobs/sha256/<hex> or <hex>.json.
digest_of() {
  local base
  base=$(basename "$1")
  printf 'sha256:%s' "${base%.json}"
}

cmd_inspect() {
  local dir=${OSW_ARTIFACT_DIR:?OSW_ARTIFACT_DIR is required} tars meta
  mapfile -t tars < <(find "$dir" -type f -name '*.tar' | LC_ALL=C sort)
  if [[ ${#tars[@]} -ne 1 ]]; then
    osw_die "The artifact $artifact must hold exactly one .tar written by docker save; it holds ${#tars[@]}." "Security: image-artifact"
  fi
  local tar=${tars[0]}
  meta=$(mktemp -d)
  trap 'rm -rf "$meta"' RETURN
  local entries
  entries=$(tar -tf "$tar") || osw_die "The artifact $artifact holds $(basename "$tar"), which is not a tar file." "Security: image-artifact"
  local name
  for name in manifest.json index.json repositories oci-layout; do
    grep -qxF "$name" <<<"$entries" && tar -xf "$tar" -C "$meta" "$name"
  done
  [[ -f $meta/manifest.json || -f $meta/index.json ]] ||
    osw_die "$(basename "$tar") has neither manifest.json nor index.json: write it with docker save." "Security: image-artifact"

  # extract_blob <digest>: pulls one blob (a small JSON document) out of the tar.
  extract_blob() {
    local hex=${1#sha256:}
    if grep -qxF "blobs/sha256/$hex" <<<"$entries"; then
      tar -xf "$tar" -C "$meta" "blobs/sha256/$hex"
      printf '%s' "$meta/blobs/sha256/$hex"
    fi
  }

  local count
  if [[ -f $meta/manifest.json ]]; then
    count=$(jq 'length' "$meta/manifest.json")
  else
    # An OCI layout only: count platform manifests reachable from the index, not attestations.
    count=0
    local digest media blob
    while IFS=$'\t' read -r digest media; do
      if [[ $media == *index* || $media == *manifest.list* ]]; then
        blob=$(extract_blob "$digest")
        [[ -n $blob ]] && count=$((count + $(jq '[.manifests[] | select((.platform.os // "") != "unknown" and ((.annotations // {})["vnd.docker.reference.type"] // "") != "attestation-manifest")] | length' "$blob")))
      else
        count=$((count + 1))
      fi
    done < <(jq -r '.manifests[] | [.digest, .mediaType] | @tsv' "$meta/index.json")
  fi
  if [[ $count -ne 1 ]]; then
    osw_die "$(basename "$tar") holds $count images; one image per call is supported. Save one image per tar and call the workflow once per image with its own artifact-slug." "Security: image-artifact"
  fi

  local tags="[]"
  [[ -f $meta/manifest.json ]] && tags=$(jq -c '[.[0].RepoTags[]?]' "$meta/manifest.json")
  if [[ -n $image ]]; then
    local wanted=${image#docker.io/}
    wanted=${wanted#library/}
    if ! jq -e --arg w "$wanted" --arg full "$image" 'any(.[]; . == $w or . == $full or ("docker.io/" + .) == $full)' <<<"$tags" >/dev/null; then
      osw_die "$(basename "$tar") does not hold the tag $image; it holds $(jq -r 'if length == 0 then "no tags" else join(", ") end' <<<"$tags")." "Security: image"
    fi
  fi

  local config="" image_id=""
  if [[ -f $meta/manifest.json ]]; then
    config=$(digest_of "$(jq -r '.[0].Config' "$meta/manifest.json")")
  fi
  if [[ -f $meta/index.json && ! -f $meta/repositories ]]; then
    # Containerd store: the descriptor index.json names for the image (the only one, or the tagged one).
    image_id=$(jq -r --arg tag "${image#docker.io/}" '
      [.manifests[] | select((.annotations // {})["vnd.docker.reference.type"] != "attestation-manifest")] as $m
      | if ($m | length) == 1 then $m[0].digest
        else (first($m[] | select((.annotations // {})["io.containerd.image.name"] | tostring | endswith($tag))) // $m[0]).digest end' "$meta/index.json")
    if [[ -z $config ]]; then
      local blob
      blob=$(extract_blob "$image_id")
      if [[ -n $blob ]] && jq -e '.manifests' "$blob" >/dev/null 2>&1; then
        blob=$(extract_blob "$(jq -r '[.manifests[] | select((.platform.os // "") != "unknown")][0].digest' "$blob")")
      fi
      [[ -n $blob ]] && config=$(jq -r '.config.digest' "$blob")
    fi
  else
    image_id=$config
  fi
  [[ -n $config && -n $image_id ]] || osw_die "Could not read the image identity from $(basename "$tar")." "Security: image-artifact"

  osw_output tar "$tar"
  osw_output source "docker-archive:$tar"
  osw_output image-id "$image_id"
  osw_output image-config-digest "$config"
  osw_summary "Image: $(basename "$tar") ($(jq -r 'join(", ")' <<<"$tags")), image ID \`$image_id\`, config \`$config\`."
}

case ${1:-} in
  validate) cmd_validate ;;
  inspect) cmd_inspect ;;
  *) osw_die "usage: resolve-image.sh validate | inspect" ;;
esac
