#!/usr/bin/env bats
# Tests for .github/actions/attest-sbom: the preflight checks, the SBOM checks
# that mirror actions/attest, the summary's verify command and the detail
# Result shows.

load helpers

digest=sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a

setup() {
  out="$BATS_TEST_TMPDIR/output"
  summary="$BATS_TEST_TMPDIR/summary"
  : >"$out"
  : >"$summary"
}

preflight() { osw_run GITHUB_OUTPUT="$out" "$@" "$OSW_ACTIONS/attest-sbom/preflight.sh"; }

@test "an empty SBOM artifact output fails before any download, saying the container scan produced no SBOM" {
  preflight OSW_SBOM_ARTIFACT= OSW_IMAGE="ghcr.io/u-ways/example@$digest" ACTIONS_ID_TOKEN_REQUEST_URL=https://token.example
  assert_failure
  assert_output_contains "The container scan produced no SBOM"
  # The download step comes after the preflight, so nothing is downloaded.
  assert_equal "$(yq '.runs.steps[0].id + " " + .runs.steps[1].id' "$OSW_ACTIONS/attest-sbom/action.yml")" "preflight download"
}

@test "without the OIDC grant the preflight fails naming both permissions" {
  preflight OSW_SBOM_ARTIFACT=syft-image.sbom.cdx.json OSW_IMAGE="ghcr.io/u-ways/example@$digest"
  assert_failure
  assert_output_contains "Grant id-token: write and attestations: write to the calling job"
}

@test "the subject is the image without tag or digest, and the digest is the one in image" {
  preflight OSW_SBOM_ARTIFACT=x OSW_IMAGE="ghcr.io/u-ways/example:1.2.0@$digest" ACTIONS_ID_TOKEN_REQUEST_URL=https://token.example OSW_VISIBILITY=public
  assert_success
  assert_equal "$(osw_output_get "$out" subject-name) $(osw_output_get "$out" subject-digest)" "ghcr.io/u-ways/example $digest"
  : >"$out"
  preflight OSW_SBOM_ARTIFACT=x OSW_IMAGE="localhost:5000/team/app@$digest" ACTIONS_ID_TOKEN_REQUEST_URL=https://token.example OSW_VISIBILITY=private
  assert_success
  assert_equal "$(osw_output_get "$out" subject-name)" localhost:5000/team/app
  assert_output_contains "::warning title=Security: attest-sbom::Attestations on private and internal repositories depend on the account's GitHub plan"
}

check() { osw_run "$OSW_ACTIONS/attest-sbom/check-sbom.sh" "$1"; }

@test "a CycloneDX or SPDX SBOM that actions/attest accepts passes" {
  printf '{"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": "urn:uuid:1", "components": []}\n' >"$BATS_TEST_TMPDIR/cdx.json"
  check "$BATS_TEST_TMPDIR/cdx.json"
  assert_success
  printf '{"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT"}\n' >"$BATS_TEST_TMPDIR/spdx.json"
  check "$BATS_TEST_TMPDIR/spdx.json"
  assert_success
}

@test "a CycloneDX SBOM without serialNumber fails naming it" {
  printf '{"bomFormat": "CycloneDX", "specVersion": "1.6"}\n' >"$BATS_TEST_TMPDIR/cdx.json"
  check "$BATS_TEST_TMPDIR/cdx.json"
  assert_failure
  assert_output_contains "The image SBOM lacks serialNumber, which actions/attest needs."
  printf '{"components": []}\n' >"$BATS_TEST_TMPDIR/other.json"
  check "$BATS_TEST_TMPDIR/other.json"
  assert_failure
  assert_output_contains "bomFormat, serialNumber and specVersion (CycloneDX) or spdxVersion and SPDXID (SPDX)"
}

@test "a 17 MB SBOM fails stating the 16 MiB limit" {
  head -c 17000000 /dev/zero | tr '\0' ' ' >"$BATS_TEST_TMPDIR/big.json"
  check "$BATS_TEST_TMPDIR/big.json"
  assert_failure
  assert_output_contains "The image SBOM is 17000000 bytes; actions/attest accepts at most 16 MiB (16777216 bytes)."
}

@test "the summary holds the URL and a ready-to-run verify command with the digest, repository, signer, predicate type and source ref" {
  osw_run GITHUB_STEP_SUMMARY="$summary" GITHUB_REPOSITORY=u-ways/example GITHUB_REF=refs/tags/v2.3.0 OSW_WORKFLOW_REPOSITORY=u-ways/oss-security-workflows \
    OSW_SUBJECT_NAME=ghcr.io/u-ways/example OSW_SUBJECT_DIGEST="$digest" OSW_ATTESTATION_URL=https://github.com/u-ways/example/attestations/42 OSW_ATTESTATION_ID=42 \
    "$OSW_ACTIONS/attest-sbom/summary.sh"
  assert_success
  assert_file_contains "$summary" "https://github.com/u-ways/example/attestations/42" \
    "gh attestation verify \"oci://ghcr.io/u-ways/example@$digest\" --repo \"u-ways/example\" --signer-workflow u-ways/oss-security-workflows/.github/workflows/security.yml --predicate-type https://cyclonedx.org/bom --source-ref \"refs/tags/v2.3.0\""
}

detail() { osw_run GITHUB_OUTPUT="$out" "$@" "$OSW_ACTIONS/attest-sbom/detail.sh" detail; }

@test "the detail names what was signed, or the stage that failed" {
  detail OSW_PREFLIGHT_OUTCOME=success OSW_DOWNLOAD_OUTCOME=success OSW_CHECK_OUTCOME=success OSW_ATTEST_OUTCOME=success \
    OSW_SUBJECT_NAME=ghcr.io/u-ways/example OSW_SUBJECT_DIGEST="$digest" OSW_ATTESTATION_URL=https://github.com/u-ways/example/attestations/42
  assert_equal "$(osw_output_get "$out" detail)" "ghcr.io/u-ways/example@$digest https://github.com/u-ways/example/attestations/42"
  for spec in "failure|||preflight failed" "success|failure||SBOM check failed" "success|success|failure|SBOM check failed" "success|success|success|signing failed"; do
    IFS='|' read -r preflight download check expected <<<"$spec"
    : >"$out"
    detail OSW_PREFLIGHT_OUTCOME="$preflight" OSW_DOWNLOAD_OUTCOME="$download" OSW_CHECK_OUTCOME="${check:-skipped}" OSW_ATTEST_OUTCOME=failure
    assert_equal "$(osw_output_get "$out" detail)" "$expected"
  done
  osw_run "$OSW_ACTIONS/attest-sbom/detail.sh" hint
  assert_output_contains "::error title=Security: attest-sbom::Signing failed. Grant id-token: write and attestations: write"
}

@test "the action pins actions/attest by SHA and pushes nothing to a registry" {
  assert_equal "$(yq '.runs.steps[] | select(.id == "attest") | .uses' "$OSW_ACTIONS/attest-sbom/action.yml")" "actions/attest@1e69f48acb82d1966a394da916b4c1698aa569d6"
  assert_equal "$(yq '.runs.steps[] | select(.id == "attest") | [.with["push-to-registry"], .with["create-storage-record"]] | join(" ")' "$OSW_ACTIONS/attest-sbom/action.yml")" "false false"
}
