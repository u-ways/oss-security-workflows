#!/usr/bin/env bats
# Tests for .github/actions/plan-scans/plan-scans.sh: every Plan failure
# scenario in the specs, and the planning rules with their skip reasons.

load helpers

setup() {
  osw_use_stubs gh
  # gh api repos/{repo} --jq '[.visibility, .license.spdx_id] | @tsv'
  osw_stub_handler gh <<<'printf "%s\t%s\n" "${STUB_VISIBILITY:-public}" "${STUB_LICENCE-MIT}"'
  out="$BATS_TEST_TMPDIR/output"
  : >"$out"
  export OSW_TODAY=2026-12-01
}

# plan [event] [jq assignments...]: run Plan on the default inputs with changes.
plan() {
  local event=${1:-pull_request} filter=${2:-.}
  local inputs
  inputs=$(jq -c "$filter" "$OSW_SAMPLES/plan-scans/defaults.json")
  : >"$out"
  osw_run GITHUB_OUTPUT="$out" OSW_INPUTS="$inputs" OSW_EVENT_NAME="$event" OSW_REPOSITORY=u-ways/example \
    OSW_TODAY="$OSW_TODAY" PATH="$PATH" STUB_VISIBILITY="${STUB_VISIBILITY:-public}" STUB_LICENCE="${STUB_LICENCE-MIT}" "$OSW_ACTIONS/plan-scans/plan-scans.sh"
}

runs() { osw_output_get "$out" run | jq -r --arg j "$1" '.[$j]'; }
reason() { osw_output_get "$out" reasons | jq -r --arg j "$1" '.[$j] // ""'; }

@test "the defaults plan every default scan on a pull request of a public repository" {
  plan
  assert_success
  assert_equal "$(osw_output_get "$out" run)" '{"sca":true,"sast":true,"secrets":true,"iac":true,"workflow-lint":true,"container-scan":false,"dependency-review":true,"scorecard":false,"osv-scanner":false,"codeql":false,"trufflehog":false,"zap":false,"attest-sbom":false}'
  assert_equal "$(osw_output_get "$out" exclude-paths)" ".oss-security-workflows"
  assert_equal "$(osw_output_get "$out" visibility)" public
}

@test "an invalid gate value names the input and lists the accepted values" {
  plan pull_request '.["sca-fail-on"] = "SEVERE"'
  assert_failure
  assert_output_contains "::error title=Security: sca-fail-on::sca-fail-on must be one of CRITICAL, HIGH, MEDIUM, LOW (case-insensitive), optionally followed by |fixed, or empty for report only"
  [[ ! -s $out ]] || refute_file_contains "$out" "run="
}

@test "several invalid inputs are reported together" {
  plan pull_request '.["working-directory"] = "../other" | .["sast-exclusions"] = "rule-x,2026-13-01"'
  assert_failure
  assert_output_contains "::error title=Security: working-directory::" "::error title=Security: sast-exclusions::sast-exclusions line 1: \"2026-13-01\" is not a calendar date"
}

@test "a path escaping the repository fails naming working-directory" {
  plan pull_request '.["working-directory"] = "services/../../etc"'
  assert_failure
  assert_output_contains "::error title=Security: working-directory::working-directory \"services/../../etc\" must not contain .. segments."
}

@test "paths are not relative to the working directory" {
  plan pull_request '.["working-directory"] = "services/api" | .["exclude-paths"] = "services/api/tests"'
  assert_success
  assert_equal "$(osw_output_get "$out" exclude-paths)" $'services/api/tests\n.oss-security-workflows'
}

@test "the self-scan exclude-paths value is valid" {
  plan pull_request '.["exclude-paths"] = "tests/fixtures, tests/samples, tests/sast-rules"'
  assert_success
  assert_equal "$(osw_output_get "$out" exclude-paths)" $'tests/fixtures\ntests/samples\ntests/sast-rules\n.oss-security-workflows'
}

@test "an exclude-paths entry with a glob fails" {
  plan pull_request '.["exclude-paths"] = "tests/*"'
  assert_failure
  assert_output_contains "::error title=Security: exclude-paths::"
}

@test "|fixed on sast-fail-on lists the inputs that accept it" {
  plan pull_request '.["sast-fail-on"] = "HIGH|fixed"'
  assert_failure
  assert_output_contains "sast-fail-on does not accept |fixed; only the inputs whose findings carry fixed-version data do: sca-fail-on, osv-scanner-fail-on, container-scan-fail-on."
}

@test "retention out of range fails naming the range" {
  plan pull_request '.["artifact-retention-days"] = 0'
  assert_failure
  assert_output_contains "::error title=Security: artifact-retention-days::artifact-retention-days must be a whole number of days from 1 to 90"
  plan pull_request '.["artifact-retention-days"] = 91'
  assert_failure
  plan pull_request '.["artifact-retention-days"] = 90'
  assert_success
}

@test "a slug with spaces is sanitised with a notice" {
  plan pull_request '.["artifact-slug"] = "Worker Image"'
  assert_success
  assert_output_contains '::notice title=Security: artifact-slug::artifact-slug "Worker Image" was sanitised to "worker-image".'
  assert_equal "$(osw_output_get "$out" artifact-slug)" worker-image
}

@test "a slug of symbols only fails" {
  plan pull_request '.["artifact-slug"] = "///"'
  assert_failure
  assert_output_contains "::error title=Security: artifact-slug::"
}

@test "an open-ended exclusion fails" {
  plan pull_request '.["sca-exclusions"] = "CVE-2026-1234,2029-12-01"'
  assert_failure
  assert_output_contains "exclusions may last at most 366 days"
}

@test "an invalid history mode lists changes, full and none" {
  plan pull_request '.["secrets-history"] = "all"'
  assert_failure
  assert_output_contains "::error title=Security: secrets-history::secrets-history must be changes, full or none; got \"all\"."
}

@test "a registry rule reference is rejected" {
  plan pull_request '.["sast-rules"] = "p/default"'
  assert_failure
  assert_output_contains "::error title=Security: sast-rules::sast-rules entry \"p/default\" is a registry rule or URL; rule entries must be paths in the repository"
  plan pull_request '.["sast-rules"] = "https://example.test/rules.yaml"'
  assert_failure
}

@test "SAST without any rules fails naming both inputs" {
  plan pull_request '.["sast-default-rules"] = false'
  assert_failure
  assert_output_contains "SAST would run without rules: sast-default-rules is false and sast-rules is empty."
}

@test "an image without a tag or digest fails, saying latest is never assumed" {
  plan pull_request '.image = "ghcr.io/acme/api"'
  assert_failure
  assert_output_contains "::error title=Security: image::image \"ghcr.io/acme/api\" has no tag or digest; the workflow never assumes latest"
}

@test "an upper-case owner is lower-cased with a notice" {
  plan pull_request '.image = "ghcr.io/Acme/api:1.2.3"'
  assert_success
  assert_equal "$(osw_output_get "$out" image-ref)" ghcr.io/acme/api:1.2.3
  assert_output_contains '::notice title=Security: image::image "ghcr.io/Acme/api:1.2.3" was normalised to "ghcr.io/acme/api:1.2.3"'
}

@test "images with whitespace, a bad digest or a bad path fail" {
  plan pull_request '.image = "ghcr.io/acme/api:1 ghcr.io/acme/web:2"'
  assert_failure
  plan pull_request '.image = "ghcr.io/acme/api@sha256:abc"'
  assert_failure
  plan pull_request '.image = "ghcr.io/acme/-api:1"'
  assert_failure
}

@test "a digest with an image artifact fails naming both inputs" {
  plan pull_request '.["image-artifact"] = "api.tar" | .image = "ghcr.io/acme/api@sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a"'
  assert_failure
  assert_output_contains "image and image-artifact conflict"
}

@test "an invalid image-artifact name fails" {
  plan pull_request '.["image-artifact"] = "images/api.tar"'
  assert_failure
  assert_output_contains "::error title=Security: image-artifact::"
}

@test "runs-on is not validated" {
  plan pull_request '.["runs-on"] = "[not json"'
  assert_success
}

@test "a turned-off scan is skipped with its reason" {
  plan pull_request '.sast = false'
  assert_success
  assert_equal "$(runs sast)" false
  assert_equal "$(reason sast)" "turned off (sast: false)"
}

@test "the SCA job runs while either sca or licences is on" {
  plan pull_request '.sca = false'
  assert_equal "$(runs sca)" true
  plan pull_request '.sca = false | .licences = false'
  assert_equal "$(reason sca)" "turned off (sca, licences: false)"
}

@test "in the merge queue every scan skips by default" {
  plan merge_group
  assert_success
  assert_equal "$(osw_output_get "$out" run | jq -c '[.[]] | unique')" "[false]"
  assert_equal "$(reason secrets)" "skipped in the merge queue: the pull request was already scanned (set scan-in-merge-queue to scan here)"
}

@test "in the merge queue scans run on request" {
  plan merge_group '.["scan-in-merge-queue"] = true'
  assert_equal "$(runs sca)" true
  assert_equal "$(runs sast)" true
}

@test "without an image the container scan is not requested" {
  plan
  assert_equal "$(reason container-scan)" "not requested (no image or image-artifact)"
  plan pull_request '.["image-artifact"] = "api.tar"'
  assert_equal "$(runs container-scan)" true
}

@test "on a push dependency review skips" {
  plan push
  assert_equal "$(runs dependency-review)" false
  assert_equal "$(reason dependency-review)" "runs only on pull_request events"
}

@test "on a private repository Scorecard skips" {
  STUB_VISIBILITY=private plan pull_request '.scorecard = true'
  assert_equal "$(runs scorecard)" false
  assert_equal "$(reason scorecard)" "runs only on public repositories"
  assert_equal "$(osw_output_get "$out" visibility)" private
  plan pull_request '.scorecard = true'
  assert_equal "$(runs scorecard)" true
}

@test "each of the seven reasons appears in docs/REPORTING.md word for word" {
  local reasons
  reasons=$(sed -nE "s/^REASON_[A-Z_]+='(.*)'$/\\1/p; s/^reason_turned_off\\(\\) \\{ printf '([^%]*)%s([^']*)'.*/\\1<input>\\2/p" "$OSW_ACTIONS/plan-scans/plan-scans.sh")
  [[ $(wc -l <<<"$reasons") -eq 7 ]] || fail "expected 7 reasons, found: $reasons"
  while IFS= read -r text; do
    assert_file_contains "$OSW_REPO_ROOT/docs/REPORTING.md" "\`$text\`"
  done <<<"$reasons"
}

# --- optional scanners --------------------------------------------------------

@test "every optional scan is turned off by default, with its reason" {
  plan
  assert_success
  for job in osv-scanner codeql trufflehog zap attest-sbom; do
    assert_equal "$(runs "$job")" false
    assert_equal "$(reason "$job")" "turned off ($job: false)"
  done
}

@test "turning one optional scanner on runs only that scanner" {
  plan pull_request '.["osv-scanner"] = true'
  assert_success
  assert_equal "$(runs osv-scanner)" true
  for job in codeql trufflehog zap attest-sbom; do assert_equal "$(runs "$job")" false; done
}

@test "the optional scans follow the merge-queue rule" {
  plan merge_group '.trufflehog = true | .["osv-scanner"] = true'
  assert_equal "$(runs trufflehog)" false
  assert_equal "$(reason trufflehog)" "skipped in the merge queue: the pull request was already scanned (set scan-in-merge-queue to scan here)"
  plan merge_group '.trufflehog = true | .["scan-in-merge-queue"] = true'
  assert_equal "$(runs trufflehog)" true
}

@test "CodeQL runs only on public repositories" {
  STUB_VISIBILITY=private plan pull_request '.codeql = true'
  assert_success
  assert_equal "$(runs codeql)" false
  assert_equal "$(reason codeql)" "runs only on public repositories"
  plan pull_request '.codeql = true'
  assert_equal "$(runs codeql)" true
}

@test "the attestation never runs on pull requests or in the merge queue, even on request" {
  local image='.image = "ghcr.io/u-ways/example@sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a"'
  for event in pull_request pull_request_target pull_request_review pull_request_review_comment merge_group; do
    plan "$event" "$image | .[\"attest-sbom\"] = true | .[\"scan-in-merge-queue\"] = true"
    assert_success
    assert_equal "$(runs attest-sbom)" false
    assert_equal "$(reason attest-sbom)" "runs only outside pull requests and the merge queue"
  done
  plan push "$image | .[\"attest-sbom\"] = true"
  assert_equal "$(runs attest-sbom)" true
  assert_equal "$(runs container-scan)" true
}

@test "the attestation runs only on push, release, schedule and workflow_dispatch events" {
  local image='.image = "ghcr.io/u-ways/example@sha256:ee6521f290b2168b6e0935a181d4cff9be1ac3f505666ef0e3c98fae8199917a"'
  for event in push release schedule workflow_dispatch; do
    plan "$event" "$image | .[\"attest-sbom\"] = true"
    assert_success
    assert_equal "$(runs attest-sbom)" true
  done
  for event in workflow_run issue_comment repository_dispatch deployment; do
    plan "$event" "$image | .[\"attest-sbom\"] = true"
    assert_success
    assert_equal "$(runs attest-sbom)" false
    assert_equal "$(reason attest-sbom)" "runs only on push, release, schedule and workflow_dispatch events"
    assert_equal "$(runs container-scan)" true
  done
}

@test "a turned-off attestation keeps the turned-off reason on a pull request" {
  plan pull_request
  assert_equal "$(reason attest-sbom)" "turned off (attest-sbom: false)"
}

@test "osv-scanner-fail-on accepts |fixed and rejects an unknown level, and its exclusions are validated" {
  plan pull_request '.["osv-scanner"] = true | .["osv-scanner-fail-on"] = "MEDIUM|fixed"'
  assert_success
  plan pull_request '.["osv-scanner-fail-on"] = "SEVERE"'
  assert_failure
  assert_output_contains "::error title=Security: osv-scanner-fail-on::osv-scanner-fail-on must be one of CRITICAL, HIGH, MEDIUM, LOW (case-insensitive), optionally followed by |fixed, or empty for report only"
  plan pull_request '.["osv-scanner-exclusions"] = "GHSA-462w-v97r-4m45 until next year"'
  assert_failure
  assert_output_contains "::error title=Security: osv-scanner-exclusions::osv-scanner-exclusions line 1: \"GHSA-462w-v97r-4m45 until next year\" is not an exclusion"
}

@test "codeql-languages accepts the languages that run no repository tooling and rejects the others with the reason" {
  plan pull_request '.codeql = true | .["codeql-languages"] = "python, actions,javascript-typescript,c-cpp,ruby"'
  assert_success
  plan pull_request '.codeql = true | .["codeql-languages"] = "python,go"'
  assert_failure
  assert_output_contains "::error title=Security: codeql-languages::codeql-languages lists go, whose CodeQL extraction needs a build, which this workflow does not run"
  for language in java-kotlin csharp rust; do
    plan pull_request ".[\"codeql-languages\"] = \"$language\""
    assert_failure
    assert_output_contains "codeql-languages lists $language, whose CodeQL extraction runs repository build tooling (Gradle or Maven, dotnet restore or build.rs), which this workflow does not run"
  done
  plan pull_request '.["codeql-languages"] = "cobol"'
  assert_failure
  assert_output_contains "codeql-languages lists \"cobol\", which is not a CodeQL language this workflow analyses; accepted languages are actions c-cpp javascript-typescript python ruby."
}

@test "codeql-query-suite, codeql-fail-on and codeql-exclusions are validated" {
  plan pull_request '.["codeql-query-suite"] = "security-experimental"'
  assert_failure
  assert_output_contains "::error title=Security: codeql-query-suite::codeql-query-suite must be default, security-extended or security-and-quality; got \"security-experimental\"."
  plan pull_request '.["codeql-fail-on"] = "HIGH|fixed"'
  assert_failure
  assert_output_contains "codeql-fail-on does not accept |fixed"
  plan pull_request '.["codeql-fail-on"] = "SEVERE"'
  assert_failure
  assert_output_contains "::error title=Security: codeql-fail-on::codeql-fail-on must be one of CRITICAL, HIGH, MEDIUM, LOW"
  plan pull_request '.["codeql-exclusions"] = "py/command-line-injection,2026-12-31,reviewed"'
  assert_success
}

@test "CodeQL on a public repository needs an OSI-approved licence that GitHub detects" {
  STUB_LICENCE=MIT plan pull_request '.codeql = true'
  assert_success
  assert_equal "$(runs codeql)" true
  for licence in CC0-1.0 NOASSERTION; do
    STUB_LICENCE=$licence plan pull_request '.codeql = true'
    assert_failure
    assert_output_contains "::error title=Security: codeql::codeql: the GitHub CodeQL terms allow CI use only on open-source codebases hosted on GitHub.com, and the detected licence of this repository is $licence"
  done
  STUB_LICENCE="" plan pull_request '.codeql = true'
  assert_failure
  assert_output_contains "the detected licence of this repository is none"
  # A private repository skips CodeQL instead, whatever its licence.
  STUB_VISIBILITY=private STUB_LICENCE="" plan pull_request '.codeql = true'
  assert_success
  assert_equal "$(reason codeql)" "runs only on public repositories"
  # Without codeql the licence is never checked.
  STUB_LICENCE="" plan pull_request
  assert_success
}

@test "the OSI licence list holds the 38 OSI-approved licences GitHub detects (design D7)" {
  expected="0BSD AFL-3.0 AGPL-3.0 Apache-2.0 Artistic-2.0 BSD-2-Clause BSD-2-Clause-Patent BSD-3-Clause BSL-1.0 BlueOak-1.0.0 CECILL-2.1 CERN-OHL-P-2.0 CERN-OHL-S-2.0 CERN-OHL-W-2.0 ECL-2.0 EPL-1.0 EPL-2.0 EUPL-1.1 EUPL-1.2 GPL-2.0 GPL-3.0 ISC LGPL-2.1 LGPL-3.0 LPPL-1.3c MIT MIT-0 MPL-2.0 MS-PL MS-RL MulanPSL-2.0 NCSA OFL-1.1 OSL-3.0 PostgreSQL UPL-1.0 Unlicense Zlib"
  assert_equal "$(paste -sd' ' "$OSW_ACTIONS/plan-scans/osi-licences.txt")" "$expected"
  assert_equal "$(wc -l <"$OSW_ACTIONS/plan-scans/osi-licences.txt")" 38
}

@test "trufflehog-results, trufflehog-config and trufflehog-exclusions are validated" {
  plan pull_request '.trufflehog = true | .["trufflehog-results"] = "verified,unknown"'
  assert_success
  plan pull_request '.["trufflehog-results"] = "verified,unverified"'
  assert_failure
  assert_output_contains "::error title=Security: trufflehog-results::trufflehog-results must be verified or verified,unknown (unverified matches are never reported); got \"verified,unverified\"."
  plan pull_request '.["trufflehog-config"] = "../x.yaml"'
  assert_failure
  assert_output_contains "::error title=Security: trufflehog-config::trufflehog-config \"../x.yaml\" must not contain .. segments."
  plan pull_request '.["trufflehog-exclusions"] = "TH-0123456789abcdef,2026-12-31,a test fixture"'
  assert_success
}

@test "ZAP needs an image, and its gate rejects CRITICAL" {
  plan pull_request '.zap = true'
  assert_failure
  assert_output_contains "::error title=Security: zap::zap needs the image to run: set image or image-artifact."
  plan pull_request '.zap = true | .["image-artifact"] = "app.tar"'
  assert_success
  assert_equal "$(runs zap)" true
  plan pull_request '.["zap-fail-on"] = "CRITICAL"'
  assert_failure
  assert_output_contains "::error title=Security: zap-fail-on::zap-fail-on does not accept CRITICAL, because this scanner never reports it; use HIGH"
}

@test "the ZAP port, path, readiness timeout and time cap are validated, and the cap must fit the job timeout" {
  plan pull_request '.["zap-target-port"] = 0'
  assert_failure
  assert_output_contains "::error title=Security: zap-target-port::zap-target-port must be a whole number from 1 to 65535; got \"0\"."
  plan pull_request '.["zap-ready-timeout-seconds"] = 5'
  assert_failure
  assert_output_contains "zap-ready-timeout-seconds must be a whole number from 10 to 600"
  plan pull_request '.["zap-openapi-path"] = "openapi.json?x=1"'
  assert_failure
  assert_output_contains "::error title=Security: zap-openapi-path::zap-openapi-path must be a URL path starting with /"
  plan pull_request '.zap = true | .image = "ghcr.io/u-ways/example:1" | .["zap-max-minutes"] = 15'
  assert_failure
  assert_output_contains "::error title=Security: zap-max-minutes::zap-max-minutes (15) plus 10 minutes for start-up, passive scanning and reports must fit in timeout-minutes (20)"
  plan pull_request '.zap = true | .image = "ghcr.io/u-ways/example:1"'
  assert_success
  plan pull_request '.["zap-max-minutes"] = 61'
  assert_failure
}

@test "a readiness timeout above 90 seconds counts against the job timeout in whole minutes" {
  plan pull_request '.zap = true | .image = "ghcr.io/u-ways/example:1" | .["zap-ready-timeout-seconds"] = 600'
  assert_failure
  assert_output_contains "::error title=Security: zap-max-minutes::zap-max-minutes (10) plus 10 minutes for start-up, passive scanning and reports, plus 9 for zap-ready-timeout-seconds (600) above 90 seconds, must fit in timeout-minutes (20); lower zap-max-minutes or zap-ready-timeout-seconds, or raise timeout-minutes."
  plan pull_request '.zap = true | .image = "ghcr.io/u-ways/example:1" | .["zap-ready-timeout-seconds"] = 600 | .["timeout-minutes"] = 29'
  assert_success
  plan pull_request '.zap = true | .image = "ghcr.io/u-ways/example:1" | .["zap-ready-timeout-seconds"] = 91'
  assert_failure
  assert_output_contains "plus 1 for zap-ready-timeout-seconds (91) above 90 seconds"
  plan pull_request '.zap = true | .image = "ghcr.io/u-ways/example:1" | .["zap-ready-timeout-seconds"] = 90'
  assert_success
}

@test "zap-container-env takes NAME=value lines, ignores blank and comment lines, and rejects runner names" {
  plan pull_request '.["zap-container-env"] = "# for the scan\n\nAUTH_ENABLED=false\nAPP_ENV=test"'
  assert_success
  plan pull_request '.["zap-container-env"] = "APP_ENV=test\nnot a pair"'
  assert_failure
  assert_output_contains "::error title=Security: zap-container-env::zap-container-env line 2 is not a NAME=value pair"
  plan pull_request '.["zap-container-env"] = "GITHUB_TOKEN=x"'
  assert_failure
  assert_output_contains "zap-container-env line 1 sets GITHUB_TOKEN; names starting GITHUB_, RUNNER_ or ACTIONS_ are reserved"
}

@test "an attestation needs a registry image with a digest and refuses an image archive" {
  plan push '.["attest-sbom"] = true'
  assert_failure
  assert_output_contains "::error title=Security: attest-sbom::attest-sbom needs a registry image with a digest: set image to image@sha256:<digest>."
  plan push '.["attest-sbom"] = true | .image = "ghcr.io/u-ways/example:1.2.0"'
  assert_failure
  assert_output_contains "attest-sbom needs image with a digest, image@sha256:<digest>, so the attestation names exactly what you pushed; image \"ghcr.io/u-ways/example:1.2.0\" has none."
  plan push '.["attest-sbom"] = true | .["image-artifact"] = "app.tar"'
  assert_failure
  assert_output_contains "an attestation needs a registry image with a digest"
}
