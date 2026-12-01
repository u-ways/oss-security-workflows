#!/usr/bin/env bash
# Verifies the e2e SBOM attestation: the attestation call returned a URL, gh
# attestation verify accepts the pinned image digest with this repository's
# security.yml as signer, the CycloneDX predicate type and this run's ref as
# source ref, as the job's printed command does, and the stored predicate is
# JSON-equal to the attested SBOM artifact.
#
# Usage: tests/e2e/verify-attestation.sh <image@sha256:digest> <attestation url> [sbom file]
#
# Reads:  GH_TOKEN (attestations: read), GITHUB_REPOSITORY, GITHUB_REF.
set -euo pipefail

image=${1:?usage: verify-attestation.sh <image@sha256:digest> <attestation url> [sbom file]}
url=${2:-}
sbom=${3:-}
repository=${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}
ref=${GITHUB_REF:?GITHUB_REF is required}

if [[ -z $url ]]; then
  echo "::error title=Attestation::the attestation call made no attestation: sbom-attestation-url is empty"
  exit 1
fi
[[ $image =~ ^(.+)@(sha256:[0-9a-f]{64})$ ]] || {
  echo "::error title=Attestation::$image has no sha256 digest"
  exit 1
}
name=${BASH_REMATCH[1]}
digest=${BASH_REMATCH[2]}
last=${name##*/}
[[ $last != *:* ]] || name=${name%:*}

result=$(mktemp)
trap 'rm -f "$result"' EXIT
echo "Attestation: $url"
gh attestation verify "oci://$name@$digest" --repo "$repository" \
  --signer-workflow "$repository/.github/workflows/security.yml" \
  --predicate-type https://cyclonedx.org/bom --source-ref "$ref" --format json >"$result"
echo "ok: gh attestation verify accepted oci://$name@$digest signed by $repository/.github/workflows/security.yml from $ref"
if [[ -n $sbom ]]; then
  if [[ $(jq -S -c '.[0].verificationResult.statement.predicate' "$result") == "$(jq -S -c '.' "$sbom")" ]]; then
    echo "ok: the attested predicate is JSON-equal to $(basename "$sbom")"
  else
    echo "::error title=Attestation::the attested predicate differs from $(basename "$sbom")"
    exit 1
  fi
fi
