#!/usr/bin/env bash
# Writes the attestation to the step summary with a ready-to-run verify
# command: the subject digest, the caller repository, this workflow as signer,
# the SBOM predicate type, and the ref the caller ran on, so the command
# accepts only attestations made from that ref.
#
# Reads:  OSW_SUBJECT_NAME, OSW_SUBJECT_DIGEST, OSW_ATTESTATION_URL,
#         OSW_ATTESTATION_ID, OSW_PREDICATE_TYPE (default CycloneDX),
#         GITHUB_REPOSITORY (the caller), GITHUB_REF (the caller's ref),
#         OSW_WORKFLOW_REPOSITORY (this workflow's repository).
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$script_dir/../lib/common.sh"

subject=${OSW_SUBJECT_NAME:?} digest=${OSW_SUBJECT_DIGEST:?}
signer="${OSW_WORKFLOW_REPOSITORY:-u-ways/oss-security-workflows}/.github/workflows/security.yml"
predicate=${OSW_PREDICATE_TYPE:-https://cyclonedx.org/bom}
command="gh attestation verify \"oci://$subject@$digest\" --repo \"${GITHUB_REPOSITORY:-<owner>/<repo>}\" --signer-workflow $signer --predicate-type $predicate --source-ref \"${GITHUB_REF:-<ref>}\""
osw_summary "### SBOM attestation"
osw_summary ""
osw_summary "Signed the image SBOM for \`$subject@$digest\`: ${OSW_ATTESTATION_URL:-no URL returned} (ID \`${OSW_ATTESTATION_ID:-unknown}\`)."
osw_summary ""
osw_summary "Verify it with:"
osw_summary ""
osw_summary '```bash'
osw_summary "$command"
osw_summary '```'
echo "$command"
