#!/usr/bin/env bats
# Tests for tests/e2e/assert.sh and assert-gate-failure.sh on stored reports.

load helpers

setup() {
  reports="$BATS_TEST_TMPDIR/reports"
  mkdir -p "$reports"
  cp "$OSW_SAMPLES/grype/sca-planted.golden.json" "$reports/grype.scan.e2e-sca-planted.json"
  jq '{artifacts: [.packages[] | {name, version, licenses: []}]}' "$OSW_SAMPLES/syft/sca-planted.golden.json" >"$reports/syft.sbom.e2e-sca-planted.syft.json"
  expectations="$BATS_TEST_TMPDIR/expectations.json"
  jq '{calls: {"e2e-sca-planted": .calls["e2e-sca-planted"]}, gates: .gates}' "$OSW_REPO_ROOT/tests/e2e/expectations.json" >"$expectations"
}

assert_e2e() { osw_run OSW_EXPECTATIONS="$expectations" "$@" "$OSW_REPO_ROOT/tests/e2e/assert.sh" "$reports" '{"e2e-planted": {"result": "success"}}'; }

@test "the stored planted SCA reports meet their expectations" {
  assert_e2e
  assert_success
  assert_output_contains "ok: e2e-sca-planted: grype.scan.e2e-sca-planted.json holds what was expected" "ok: e2e-sca-planted: syft.sbom.e2e-sca-planted.syft.json holds what was expected"
}

@test "a planted expectation pointed at a missing ID fails and names it" {
  jq '.calls["e2e-sca-planted"].reports.grype.ids += [{"id": "CVE-0000-0000"}]' "$expectations" >"$expectations.new" && mv "$expectations.new" "$expectations"
  assert_e2e
  assert_failure
  assert_output_contains 'grype.scan.e2e-sca-planted.json has no finding {"id":"CVE-0000-0000"}'
}

@test "an empty planted report fails and names the report" {
  jq '.findings = []' "$reports/grype.scan.e2e-sca-planted.json" >"$reports/x" && mv "$reports/x" "$reports/grype.scan.e2e-sca-planted.json"
  assert_e2e
  assert_failure
  assert_output_contains "the planted report grype.scan.e2e-sca-planted.json is empty"
}

@test "an SBOM that lacks a matched package fails" {
  jq '.artifacts |= map(select(.name != "pyyaml"))' "$reports/syft.sbom.e2e-sca-planted.syft.json" >"$reports/x" && mv "$reports/x" "$reports/syft.sbom.e2e-sca-planted.syft.json"
  assert_e2e
  assert_failure
  assert_output_contains "lacks the matched package pyyaml@5.3"
}

@test "a failed e2e call fails the assertions" {
  osw_run OSW_EXPECTATIONS="$expectations" "$OSW_REPO_ROOT/tests/e2e/assert.sh" "$reports" '{"e2e-clean": {"result": "failure"}}'
  assert_failure
  assert_output_contains "e2e-clean ended failure; every e2e call must succeed"
}

@test "the planted secret must appear in no artifact" {
  printf 'leaked value: plantedvalue\n' >"$reports/gitleaks.scan.e2e-secrets-planted.native.json"
  assert_e2e OSW_PLANTED_SECRET=plantedvalue
  assert_failure
  assert_output_contains "the planted secret value appears in gitleaks.scan.e2e-secrets-planted.native.json"
}

@test "a gate test passes when enforce failed with errors naming the tool and the input" {
  osw_run "$OSW_REPO_ROOT/tests/e2e/assert-gate-failure.sh" sca failure '["grype: 4 blocking findings breach sca-fail-on (HIGH|fixed). Fix them."]'
  assert_success
  osw_run "$OSW_REPO_ROOT/tests/e2e/assert-gate-failure.sh" iac failure '["checkov: 3 blocking findings breach iac-fail-on (HIGH)."]'
  assert_failure
  assert_output_contains "no enforce error names hadolint and iac-fail-on"
}

@test "a gate that stops failing fails the gate test, saying the outcome was success" {
  osw_run "$OSW_REPO_ROOT/tests/e2e/assert-gate-failure.sh" iac success '[]'
  assert_failure
  assert_output_contains "the iac enforce step's outcome was success"
}

@test "image calls: docker load must give the image-id output, counts need a critical and a fixable object, registry digests are sha256" {
  osw_use_stubs docker
  osw_stub_handler docker <<'HANDLER'
case $1 in
  load) echo "Loaded image: osw-e2e/planted:e2e" ;;
  image) echo "sha256:$(printf '1%.0s' {1..64})" ;;
esac
HANDLER
  : >"$reports/e2e-image-planted.tar"
  jq '{calls: {}, images: {"e2e-image-planted": {"tar": "e2e-image-planted.tar", "load_matches_image_id": true, "min_critical": 1}, "e2e-registry-image": {"registry_digest": true}}}' -n >"$expectations"
  id="sha256:$(printf '1%.0s' {1..64})"
  counts='{"critical":1,"high":0,"medium":0,"low":0,"unknown":0,"fixable":{"critical":1,"high":0,"medium":0,"low":0,"unknown":0}}'
  needs=$(jq -nc --arg id "$id" --arg counts "$counts" --arg digest "sha256:$(printf 'a%.0s' {1..64})" \
    '{"e2e-image-planted": {result: "success", outputs: {"image-id": $id, "image-counts": $counts}}, "e2e-registry-image": {result: "success", outputs: {"image-digest": $digest}}}')
  osw_run OSW_EXPECTATIONS="$expectations" PATH="$PATH" "$OSW_REPO_ROOT/tests/e2e/assert.sh" "$reports" "$needs"
  assert_success
  assert_output_contains "docker load gives the image-id output $id" "image-counts $counts" "e2e-registry-image: image-digest sha256:aaaa"
  needs=$(jq -c '.["e2e-image-planted"].outputs["image-id"] = "sha256:other" | .["e2e-registry-image"].outputs["image-digest"] = ""' <<<"$needs")
  osw_run OSW_EXPECTATIONS="$expectations" PATH="$PATH" "$OSW_REPO_ROOT/tests/e2e/assert.sh" "$reports" "$needs"
  assert_failure
  assert_output_contains "but the image-id output is sha256:other" 'image-digest "" is not a sha256 digest'
}

@test "an expected title prefix must match: the OSV planted report lists the malicious package" {
  cp "$OSW_SAMPLES/osv-scanner/planted.golden.json" "$reports/osv-scanner.scan.e2e-osv-scanner-planted.json"
  jq '{calls: {"e2e-osv-scanner-planted": .calls["e2e-osv-scanner-planted"]}}' "$OSW_REPO_ROOT/tests/e2e/expectations.json" >"$expectations"
  assert_e2e
  assert_success
  jq '(.findings[] | select(.id == "MAL-2025-20690") | .title) = "flatmap-stream"' "$OSW_SAMPLES/osv-scanner/planted.golden.json" >"$reports/osv-scanner.scan.e2e-osv-scanner-planted.json"
  assert_e2e
  assert_failure
  assert_output_contains 'has no finding {"id":"MAL-2025-20690"'
}

@test "in the gate-tests job, the gate test also checks that the reports were written" {
  runner="$BATS_TEST_TMPDIR/runner"
  mkdir -p "$runner/osw/report/osv-scanner.scan.gate-osv-scanner"
  printf '{}\n' >"$runner/osw/report/osv-scanner.scan.gate-osv-scanner/osv-scanner.scan.gate-osv-scanner.json"
  errors='["osv-scanner: 3 blocking findings breach osv-scanner-fail-on (HIGH|fixed)."]'
  osw_run RUNNER_TEMP="$runner" "$OSW_REPO_ROOT/tests/e2e/assert-gate-failure.sh" osv-scanner failure "$errors"
  assert_failure
  assert_output_contains "ok: osv-scanner.scan.gate-osv-scanner.json was written" "osv-scanner.scan.gate-osv-scanner.sarif was not written before the gate failed"
  printf '{}\n' >"$runner/osw/report/osv-scanner.scan.gate-osv-scanner/osv-scanner.scan.gate-osv-scanner.sarif"
  osw_run RUNNER_TEMP="$runner" "$OSW_REPO_ROOT/tests/e2e/assert-gate-failure.sh" osv-scanner failure "$errors"
  assert_success
}

@test "TruffleHog expectations: at least one unknown finding, one TH- fingerprint, all under the planted fixture, no native report" {
  jq '.findings = [.findings[] | .location.path = "tests/fixtures/trufflehog/planted/settings.env"]' "$OSW_SAMPLES/trufflehog/unknown.golden.json" >"$reports/trufflehog.scan.e2e-trufflehog-planted.json"
  jq '{calls: {"e2e-trufflehog-planted": .calls["e2e-trufflehog-planted"]}}' "$OSW_REPO_ROOT/tests/e2e/expectations.json" >"$expectations"
  assert_e2e OSW_PLANTED_SECRET=not-in-any-report
  assert_success
  assert_output_contains "ok: e2e-trufflehog-planted: no artifact trufflehog.scan.e2e-trufflehog-planted.native.json"
  : >"$reports/trufflehog.scan.e2e-trufflehog-planted.native.json"
  jq '.findings[1].id = "TH-ffffffffffffffff" | .findings[1].location.path = "app/secret.env"' "$OSW_SAMPLES/trufflehog/unknown.golden.json" >"$reports/trufflehog.scan.e2e-trufflehog-planted.json"
  assert_e2e OSW_PLANTED_SECRET=not-in-any-report
  assert_failure
  assert_output_contains "the artifact trufflehog.scan.e2e-trufflehog-planted.native.json must not exist" "has several finding IDs, expected one" "has a finding at app/secret.env, outside tests/fixtures/trufflehog/planted/"
  # A verified finding (CRITICAL) means the unreachable verifier answered: the e2e leg must report unknown only.
  rm -f "$reports/trufflehog.scan.e2e-trufflehog-planted.native.json"
  jq '.findings = [.findings[] | .location.path = "tests/fixtures/trufflehog/planted/settings.env"] | .findings[0].severity = "CRITICAL" | .findings[0].title = "OswFixtureToken secret, verified"' \
    "$OSW_SAMPLES/trufflehog/unknown.golden.json" >"$reports/trufflehog.scan.e2e-trufflehog-planted.json"
  assert_e2e OSW_PLANTED_SECRET=not-in-any-report
  assert_failure
  assert_output_contains "has 1 CRITICAL findings, expected at most 0"
}

@test "the leak check finds the planted value in a staged report and the log check reads every completed TruffleHog job log" {
  runner="$BATS_TEST_TMPDIR/runner"
  report="$runner/osw/report/trufflehog.scan.gate-trufflehog"
  mkdir -p "$report"
  token="oswfixture_$(printf 'ab%.0s' {1..16})"
  printf 'OSW_FIXTURE_TOKEN=%s\n' "$token" >"$BATS_TEST_TMPDIR/settings.env"
  jq '.findings[0].severity = "CRITICAL" | .findings[0].title = "OswFixtureToken secret, verified"' "$OSW_SAMPLES/trufflehog/unknown.golden.json" >"$report/trufflehog.scan.gate-trufflehog.json"
  osw_run RUNNER_TEMP="$runner" OSW_PLANTED_FILE="$BATS_TEST_TMPDIR/settings.env" "$OSW_REPO_ROOT/tests/e2e/check-secret-absent.sh" gate-trufflehog
  assert_success
  assert_output_contains "ok: the report holds a verified finding" "ok: the planted value is absent"
  printf 'leak %s\n' "$token" >"$report/trufflehog.scan.gate-trufflehog.sarif"
  osw_run RUNNER_TEMP="$runner" OSW_PLANTED_FILE="$BATS_TEST_TMPDIR/settings.env" "$OSW_REPO_ROOT/tests/e2e/check-secret-absent.sh" gate-trufflehog
  assert_failure
  refute_output_contains "$token"
  osw_use_stubs gh
  # The jobs API answer after --jq '.jobs[]': one object per job.
  cat >"$BATS_TEST_TMPDIR/jobs.json" <<'JOBS'
{"id": 11, "name": "E2E optional planted (trufflehog) / TruffleHog", "status": "completed", "conclusion": "success"}
{"id": 12, "name": "E2E optional clean (trufflehog) / TruffleHog", "status": "completed", "conclusion": "success"}
{"id": 13, "name": "Gate tests (trufflehog)", "status": "completed", "conclusion": "success"}
{"id": 14, "name": "Security / TruffleHog", "status": "completed", "conclusion": "success"}
{"id": 15, "name": "E2E planted (sca) / TruffleHog", "status": "completed", "conclusion": "skipped"}
{"id": 16, "name": "Gate tests (gitleaks)", "status": "completed", "conclusion": "success"}
{"id": 17, "name": "Other / TruffleHog", "status": "in_progress", "conclusion": null}
JOBS
  osw_stub_handler gh <<HANDLER
case "\$*" in
  *"/attempts/2/jobs"*) cat "$BATS_TEST_TMPDIR/jobs.json" ;;
  *"/jobs/12/logs"* | *"/jobs/13/logs"*) echo "leaked $token" ;;
  *"/logs"*) echo "clean log" ;;
esac
HANDLER
  osw_run GITHUB_REPOSITORY=u-ways/example GITHUB_RUN_ID=5 GITHUB_RUN_ATTEMPT=2 OSW_PLANTED_FILE="$BATS_TEST_TMPDIR/settings.env" PATH="$PATH" "$OSW_REPO_ROOT/tests/e2e/check-logs.sh"
  assert_failure
  assert_output_contains "ok: the planted value is absent from the log of E2E optional planted (trufflehog) / TruffleHog" \
    "the planted TruffleHog value appears in the log of E2E optional clean (trufflehog) / TruffleHog" \
    "the planted TruffleHog value appears in the log of Gate tests (trufflehog)" \
    "ok: the planted value is absent from the log of Security / TruffleHog"
  refute_output_contains "$token" "E2E planted (sca) / TruffleHog" "Gate tests (gitleaks)" "Other / TruffleHog"
  refute_file_contains "$STUB_LOG" "/jobs/15/logs" "/jobs/16/logs" "/jobs/17/logs"
}

@test "a call's checks run even when it expects no particular ID" {
  jq '.findings += [.findings[0]]' "$OSW_SAMPLES/grype/sca-planted.golden.json" >"$reports/grype.scan.e2e-sca-planted.json"
  jq -n '{calls: {"e2e-sca-planted": {reports: {grype: {max_findings: 1}}}}}' >"$expectations"
  assert_e2e
  assert_failure
  assert_output_contains "findings, expected at most 1"
}

@test "an event-gated call may be skipped on other events, and its outputs are checked on its own event" {
  jq '{calls: {}, event_gated: .event_gated, outputs: .outputs}' "$OSW_REPO_ROOT/tests/e2e/expectations.json" >"$expectations"
  osw_run OSW_EXPECTATIONS="$expectations" GITHUB_EVENT_NAME=push "$OSW_REPO_ROOT/tests/e2e/assert.sh" "$reports" '{"e2e-attest-pr": {"result": "skipped"}}'
  assert_success
  assert_output_contains "ok: e2e-attest-pr skipped: it runs on pull_request events only" "ok: e2e-attest-pr: outputs not checked on push event"
  results='{"attest-sbom":{"result":"skipped","detail":"runs only outside pull requests and the merge queue"}}'
  needs=$(jq -nc --arg r "$results" '{"e2e-attest-pr": {result: "success", outputs: {"sbom-attestation-url": "", results: $r}}}')
  osw_run OSW_EXPECTATIONS="$expectations" GITHUB_EVENT_NAME=pull_request "$OSW_REPO_ROOT/tests/e2e/assert.sh" "$reports" "$needs"
  assert_success
  assert_output_contains "ok: e2e-attest-pr: its outputs hold what was expected"
  needs=$(jq -c '.["e2e-attest-pr"].outputs["sbom-attestation-url"] = "https://example.test/a" | .["e2e-attest-pr"].outputs.results = "{\"attest-sbom\":{\"result\":\"passed\"}}"' <<<"$needs")
  osw_run OSW_EXPECTATIONS="$expectations" GITHUB_EVENT_NAME=pull_request "$OSW_REPO_ROOT/tests/e2e/assert.sh" "$reports" "$needs"
  assert_failure
  assert_output_contains 'output sbom-attestation-url is "https://example.test/a", expected ""' 'results.attest-sbom.result is "passed", expected "skipped"'
  osw_run OSW_EXPECTATIONS="$expectations" GITHUB_EVENT_NAME=pull_request "$OSW_REPO_ROOT/tests/e2e/assert.sh" "$reports" '{"e2e-attest-pr": {"result": "skipped"}}'
  assert_failure
  assert_output_contains "e2e-attest-pr ended skipped; every e2e call must succeed"
}

@test "the attestation check fails on an empty URL and names the stored predicate check" {
  osw_run GITHUB_REPOSITORY=u-ways/example GITHUB_REF=refs/heads/main "$OSW_REPO_ROOT/tests/e2e/verify-attestation.sh" "registry.k8s.io/pause:3.10@sha256:$(printf 'a%.0s' {1..64})" ""
  assert_failure
  assert_output_contains "the attestation call made no attestation: sbom-attestation-url is empty"
  osw_use_stubs gh
  printf '{"bomFormat": "CycloneDX", "specVersion": "1.6"}\n' >"$BATS_TEST_TMPDIR/sbom.json"
  osw_stub_handler gh <<'HANDLER'
echo '[{"verificationResult": {"statement": {"predicate": {"specVersion": "1.6", "bomFormat": "CycloneDX"}}}}]'
HANDLER
  osw_run GITHUB_REPOSITORY=u-ways/example GITHUB_REF=refs/heads/main PATH="$PATH" "$OSW_REPO_ROOT/tests/e2e/verify-attestation.sh" "registry.k8s.io/pause:3.10@sha256:$(printf 'a%.0s' {1..64})" https://example.test/a "$BATS_TEST_TMPDIR/sbom.json"
  assert_success
  assert_output_contains "ok: the attested predicate is JSON-equal to sbom.json"
  assert_file_contains "$STUB_LOG" "gh attestation verify oci://registry.k8s.io/pause@sha256:aaaa" "--repo u-ways/example --signer-workflow u-ways/example/.github/workflows/security.yml --predicate-type https://cyclonedx.org/bom --source-ref refs/heads/main --format json"
}
