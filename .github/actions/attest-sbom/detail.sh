#!/usr/bin/env bash
# The detail Result shows for the SBOM attestation: what was signed and where
# to see it, or the stage that failed (preflight, SBOM check or signing); and
# the permission hint repeated after a refused signing.
#
# Usage: detail.sh detail | hint
#
# Reads:  OSW_PREFLIGHT_OUTCOME, OSW_DOWNLOAD_OUTCOME, OSW_CHECK_OUTCOME,
#         OSW_ATTEST_OUTCOME, OSW_SUBJECT_NAME, OSW_SUBJECT_DIGEST,
#         OSW_ATTESTATION_URL.
# Writes: output detail.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$script_dir/../lib/common.sh"

if [[ ${1:-detail} == hint ]]; then
  osw_error "Signing failed. Grant id-token: write and attestations: write to the calling job, and check that attestations are available for this repository." "Security: attest-sbom"
  exit 0
fi

if [[ ${OSW_PREFLIGHT_OUTCOME:-} != success ]]; then
  detail="preflight failed"
elif [[ ${OSW_DOWNLOAD_OUTCOME:-} != success || ${OSW_CHECK_OUTCOME:-} != success ]]; then
  detail="SBOM check failed"
elif [[ ${OSW_ATTEST_OUTCOME:-} != success ]]; then
  detail="signing failed"
else
  detail="${OSW_SUBJECT_NAME:-}@${OSW_SUBJECT_DIGEST:-} ${OSW_ATTESTATION_URL:-}"
fi
osw_output detail "$detail"
