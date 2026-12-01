# oss-security-workflows: every command a contributor or CI runs.
# Recipes are named [verb]-[noun]. Run `just` to list them.

set shell := ["bash", "-euo", "pipefail", "-c"]
set positional-arguments := true

export PATH := justfile_directory() / ".tools/bin" + ":" + env_var("PATH")
export OPENSPEC_TELEMETRY := "0"
export OPENSPEC_NO_UPDATE_CHECK := "1"

# Shell sources linted and formatted (fixtures and rule targets are test data).
shell_dirs := "scripts .github/actions tests/unit tests/e2e"

# List every recipe.
default:
    @just --list

# Install every tool pinned in versions.json into .tools/bin (or only the named tools).
install-tools *tools:
    ./scripts/install-tools.sh "$@"

# Lint shell scripts with shellcheck and check their formatting with shfmt.
lint-shell:
    #!/usr/bin/env bash
    set -euo pipefail
    mapfile -t files < <(shfmt -f {{ shell_dirs }} | sort)
    shellcheck -x "${files[@]}"
    shfmt -d "${files[@]}"
    echo "Linted ${#files[@]} shell files."

# Format shell scripts with shfmt.
format-shell:
    shfmt -w $(shfmt -f {{ shell_dirs }})

# Lint this repository's workflows and actions with actionlint and zizmor.
lint-workflows:
    actionlint
    if [[ -n "${GH_TOKEN:-}" ]]; then zizmor --no-progress .github/workflows .github/actions; else zizmor --no-progress --offline .github/workflows .github/actions; fi

# Run the bats unit tests (or the named test files).
test-unit *files:
    bats --timing "${@:-tests/unit}"

# Rewrite the golden files from the current normalisers, for review in the diff.
update-golden:
    OSW_UPDATE_GOLDEN=1 bats tests/unit

# Test every default Opengrep rule against its target in tests/sast-rules.
test-rules:
    ./scripts/test-rules.sh

# Check versions.json offline: its shape, and no pin written anywhere else.
check-versions:
    ./scripts/versions.sh check

# Verify every pin against GitHub release assets and registries (needs GH_TOKEN or gh login).
verify-versions *tools:
    ./scripts/versions.sh verify "$@"

# Fill in the digest of every pin for the version written in versions.json.
pin-versions *tools:
    ./scripts/versions.sh pin "$@"

# Validate every OpenSpec spec and change strictly.
validate-specs:
    openspec validate --all --strict --no-interactive

# Fail unless a step outcome equals the expected one (used by the action tests in CI).
assert-outcome actual expected:
    @if [[ "$1" != "$2" ]]; then echo "::error title=Action test::expected outcome $2, got ${1:-<empty>}"; exit 1; fi; echo "outcome $1 as expected"

# Fail when any job in a needs JSON object failed or was cancelled (the Checks
# aggregate in CI). Skipped jobs pass: event-gated jobs such as e2e-attest-pr
# skip on push, and a job skipped because a job it needs failed still fails
# Checks through that failure.
assert-needs needs:
    #!/usr/bin/env bash
    set -euo pipefail
    failed=$(jq -r 'to_entries[] | select(.value.result != "success" and .value.result != "skipped") | "\(.key): \(.value.result)"' <<<"$1")
    if [[ -n $failed ]]; then
      while IFS= read -r line; do echo "::error title=Checks::$line"; done <<<"$failed"
      exit 1
    fi
    echo "No required job failed or was cancelled: $(jq -r 'to_entries | map("\(.key) \(.value.result)") | join(", ")' <<<"$1")"

# Build and save the container-scan fixtures for the e2e image calls.
build-e2e-images:
    ./scripts/build-e2e-images.sh

# Write the pinned e2e registry image (versions.json) as the registry-image output.
read-e2e-registry-image:
    @printf 'registry-image=%s\n' "$(jq -r '.images["e2e-registry-image"] | "\(.image):\(.version)@\(.digest)"' versions.json)" >>"${GITHUB_OUTPUT:-/dev/stdout}"

# Verify the e2e SBOM attestation of an image@digest with gh, and compare its predicate with the SBOM.
verify-e2e-attestation image url sbom="":
    ./tests/e2e/verify-attestation.sh "$1" "$2" "$3"

# Build and save the ZAP API scan fixtures from the pinned base image for the e2e calls.
build-e2e-zap-images:
    ./scripts/build-e2e-zap-images.sh

# Fail unless a file holds a text (used by the action tests).
assert-file-text file text:
    @if grep -qF -- "$2" "$1" 2>/dev/null; then echo "$1 holds the expected text"; else echo "::error title=Action test::$1 does not hold: $2"; exit 1; fi

# Check the downloaded e2e reports against tests/e2e/expectations.json.
assert-e2e reports needs="{}":
    ./tests/e2e/assert.sh "$1" "$2"

# Fail when the planted TruffleHog value appears in the log of a TruffleHog job or the TruffleHog gate test of this run (needs actions: read).
check-e2e-logs:
    ./tests/e2e/check-logs.sh

# Check the TruffleHog gate test: a verified finding, and no planted value in its reports, summaries or comment body.
check-secret-absent slug:
    ./tests/e2e/check-secret-absent.sh "$1"

# Start the local TruffleHog verification endpoint (tests/e2e/verifier.py) on 127.0.0.1:8765 in the background.
start-e2e-verifier:
    #!/usr/bin/env bash
    set -euo pipefail
    nohup python3 tests/e2e/verifier.py >"${RUNNER_TEMP:-/tmp}/osw-verifier.log" 2>&1 &
    for _ in $(seq 1 50); do
      if curl -s -o /dev/null -X POST http://127.0.0.1:8765/verify; then echo "The verifier listens on 127.0.0.1:8765."; exit 0; fi
      sleep 0.2
    done
    echo "::error title=Verifier::the verifier did not start"; exit 1

# Fail unless a findings document holds exactly the expected number of findings (used by the action tests).
assert-finding-count document count:
    @n=$(jq '.findings | length' "$1"); if [[ $n != "$2" ]]; then echo "::error title=Action test::expected $2 findings in $1, got $n"; exit 1; fi; echo "$n findings as expected"

# Check a gate test: the enforce outcome was failure and its errors name the expected tools.
assert-gate-failure scan outcome errors:
    ./tests/e2e/assert-gate-failure.sh "$1" "$2" "$3"

# Show how the live repository rulesets differ from .github/rulesets (needs gh).
plan-rulesets:
    ./scripts/rulesets.sh plan

# Create or update the repository rulesets from .github/rulesets (needs an admin token).
apply-rulesets:
    ./scripts/rulesets.sh apply

# Draft the next patch release for the current commit (draft-release.yml runs this on main).
draft-release:
    ./scripts/draft-release.sh

# Publish a drafted release and move the floating major tag with your own credentials.
publish-release tag:
    ./scripts/publish-release.sh "$1"

# Fail unless the floating major tag points at a published release (publish-release.yml).
check-release-tags tag:
    ./scripts/check-release-tags.sh "$1"

# Pin README and docs examples of security.yml to the latest published release.
pin-docs:
    ./scripts/pin-docs.sh

# Export each diagram's PNG with the draw.io desktop app and record its .sha256 sidecar.
export-diagrams:
    ./scripts/export-diagrams.sh

# Run every local check: the same recipes CI runs.
check: lint-shell lint-workflows test-unit test-rules check-versions validate-specs
