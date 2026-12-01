#!/usr/bin/env bash
# The checks before any download or signing: the container scan published the
# image SBOM, the runner can request an OIDC token, and the subject is the
# image without tag or digest with the sha256 digest in image (Plan has
# required one). A private repository gets a warning, because attestations
# there depend on the account's GitHub plan.
#
# Reads:  OSW_SBOM_ARTIFACT (the container scan's image-sbom-artifact output),
#         OSW_IMAGE (the plan's image-ref), OSW_VISIBILITY,
#         ACTIONS_ID_TOKEN_REQUEST_URL (set by the runner with id-token: write).
# Writes: outputs subject-name and subject-digest; errors naming the stage.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$script_dir/../lib/common.sh"

title="Security: attest-sbom"
[[ -n ${OSW_SBOM_ARTIFACT:-} ]] ||
  osw_die "The container scan produced no SBOM, so there is nothing to attest. Check the Container scan job." "$title"
if [[ -z ${ACTIONS_ID_TOKEN_REQUEST_URL:-} ]]; then
  osw_die "The runner cannot request an OIDC token. Grant id-token: write and attestations: write to the calling job, on the call that attests only." "$title"
fi
image=${OSW_IMAGE:-}
[[ $image =~ ^(.+)@(sha256:[0-9a-f]{64})$ ]] || osw_die "attest-sbom needs image with a digest, image@sha256:<digest>; got \"$image\"." "$title"
name=${BASH_REMATCH[1]}
digest=${BASH_REMATCH[2]}
# Drop a tag: a colon after the last slash (a colon before it is a registry port).
last=${name##*/}
[[ $last != *:* ]] || name=${name%:*}
if [[ ${OSW_VISIBILITY:-} == private || ${OSW_VISIBILITY:-} == internal ]]; then
  osw_warn "Attestations on private and internal repositories depend on the account's GitHub plan; the signing step fails without it." "$title"
fi
osw_output subject-name "$name"
osw_output subject-digest "$digest"
