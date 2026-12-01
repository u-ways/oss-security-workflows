#!/usr/bin/env bats
# Tests for .github/actions/zap with stubbed docker: the registry credentials
# and their removal, the container's isolation and names, the readiness wait,
# the clean-up, the rendered plan, and the report reduction and normaliser
# against the stored ZAP report and golden files.

load helpers

setup() {
  osw_use_stubs docker
  export HOME="$BATS_TEST_TMPDIR/home"
  mkdir -p "$HOME"
  runner="$BATS_TEST_TMPDIR/runner"
  mkdir -p "$runner"
  out="$BATS_TEST_TMPDIR/output"
  : >"$out"
  zap_image=$(jq -r '.images.zap | "\(.image):\(.version)@\(.digest)"' "$OSW_REPO_ROOT/versions.json")
}

# docker_handler: record argv with the DOCKER_CONFIG it ran under; answer
# inspect from STUB_TARGET_RUNNING, STUB_TARGET_EXIT, STUB_WAIT_RUNNING and
# STUB_WAIT_EXIT; fail a pull with STUB_PULL_ERROR.
docker_handler() {
  osw_stub_handler docker <<'HANDLER'
printf 'DOCKER_CONFIG=%s exists=%s\n' "${DOCKER_CONFIG:-}" "$([[ -n ${DOCKER_CONFIG:-} && -d $DOCKER_CONFIG ]] && echo yes || echo no)" >>"$STUB_LOG"
case "$1" in
  login) cat >/dev/null; mkdir -p "$DOCKER_CONFIG"; echo '{"auths": {}}' >"$DOCKER_CONFIG/config.json" ;;
  pull) [[ -z ${STUB_PULL_ERROR:-} ]] || { echo "$STUB_PULL_ERROR" >&2; exit 1; } ;;
  inspect)
    case "$*" in
      *Running*-target) echo "${STUB_TARGET_RUNNING:-true}" ;;
      *ExitCode*-target) echo "${STUB_TARGET_EXIT:-0}" ;;
      *Running*-wait) echo "${STUB_WAIT_RUNNING:-false}" ;;
      *ExitCode*-wait) echo "${STUB_WAIT_EXIT:-0}" ;;
    esac ;;
  logs) printf '%s\n' "AUTH_ENABLED is not false and no identity provider is configured; exiting." "::error title=Security: zap::forged by the target" ;;
  run)
    # The scanner: write the stored report into the mounted work directory,
    # and a log line that looks like a workflow command.
    if [[ " $* " == *" --rm "* ]]; then
      wrk=""
      prev=""
      for arg in "$@"; do
        [[ $prev == -v ]] && wrk=${arg%%:/zap/wrk:rw}
        prev=$arg
      done
      cp "$STUB_ZAP_REPORT" "$wrk/zap.json"
      printf '%s\n' "Automation plan succeeded" "::add-mask::forged by the target"
    fi ;;
esac
exit 0
HANDLER
}

zap() { # zap <script and args> [NAME=value...] -- runs with the stub and runner variables
  local script=$1
  shift
  local -a args=()
  while [[ $# -gt 0 && $1 != *=* ]]; do
    args+=("$1")
    shift
  done
  osw_run RUNNER_TEMP="$runner" GITHUB_OUTPUT="$out" GITHUB_RUN_ID=42 GITHUB_RUN_ATTEMPT=1 OSW_SLUG=api HOME="$HOME" \
    PATH="$PATH" STUB_LOG="$STUB_LOG" STUB_DOCKER_HANDLER="$STUB_DOCKER_HANDLER" OSW_POLL_SECONDS=0 \
    STUB_ZAP_REPORT="$OSW_SAMPLES/zap/planted.zap.json" "$@" \
    "$OSW_ACTIONS/zap/$script" "${args[@]}"
}

@test "the ZAP image comes only from versions.json" {
  run bash -c 'source "$1/lib/common.sh"; source "$1/zap/zap-image.sh"; osw_zap_image' _ "$OSW_ACTIONS"
  assert_equal "$output" "$zap_image"
  jq '.images.zap.digest = "sha256:0000000000000000000000000000000000000000000000000000000000000001"' "$OSW_REPO_ROOT/versions.json" >"$BATS_TEST_TMPDIR/versions.json"
  run env OSW_VERSIONS_FILE="$BATS_TEST_TMPDIR/versions.json" bash -c 'source "$1/lib/common.sh"; source "$1/zap/zap-image.sh"; osw_zap_image' _ "$OSW_ACTIONS"
  assert_equal "$output" "ghcr.io/zaproxy/zaproxy:2.17.0@sha256:0000000000000000000000000000000000000000000000000000000000000001"
  run grep -rn "zaproxy" "$OSW_ACTIONS/zap" --include='*.sh' --include='*.yml'
  assert_equal "$output" ""
}

@test "a ghcr.io image is pulled with the job token through a temporary DOCKER_CONFIG that is gone before anything starts" {
  docker_handler
  zap acquire.sh OSW_SOURCE=registry:ghcr.io/u-ways/example:1.2.0 OSW_TOKEN=job-token OSW_ACTOR=octo
  assert_success
  assert_equal "$(osw_output_get "$out" image)" ghcr.io/u-ways/example:1.2.0
  assert_file_contains "$STUB_LOG" "docker login ghcr.io --username octo --password-stdin" "docker pull --quiet ghcr.io/u-ways/example:1.2.0" "docker pull --quiet $zap_image"
  config=$(grep -m1 -oE "DOCKER_CONFIG=[^ ]+ exists=yes" "$STUB_LOG" | sed -E 's/^DOCKER_CONFIG=([^ ]+) .*/\1/')
  [[ $config == "$runner/"* ]] || fail "the login did not use a DOCKER_CONFIG under RUNNER_TEMP: $config"
  [[ ! -e $config ]] || fail "the temporary DOCKER_CONFIG $config was not deleted"
  refute_file_contains "$STUB_LOG" "job-token"
  [[ ! -e $HOME/.docker ]] || fail "something was written under ~/.docker"
  # The ZAP image is pulled with no credentials.
  assert_equal "$(grep -A1 "docker pull --quiet $zap_image" "$STUB_LOG" | sed -n 2p)" "DOCKER_CONFIG= exists=no"
}

@test "a refused pull suggests packages: read or the registry secrets" {
  docker_handler
  zap acquire.sh OSW_SOURCE=registry:ghcr.io/u-ways/private:1 OSW_TOKEN=job-token STUB_PULL_ERROR="Error response from daemon: denied: permission_denied"
  assert_failure
  assert_output_contains "grant packages: read to the calling job" "pass REGISTRY_USERNAME and REGISTRY_PASSWORD"
  run find "$runner" -name 'osw-docker-config.*'
  assert_equal "$output" ""
}

@test "a tar is loaded and run by its image ID, with no login" {
  docker_handler
  zap acquire.sh OSW_SOURCE=docker-archive:/tmp/e2e-zap-planted.tar OSW_IMAGE_ID=sha256:abc
  assert_success
  assert_equal "$(osw_output_get "$out" image)" sha256:abc
  assert_file_contains "$STUB_LOG" "docker load -i /tmp/e2e-zap-planted.tar"
  refute_file_contains "$STUB_LOG" "docker login"
}

@test "the container starts isolated on an internal network, with only the validated environment and no published port" {
  docker_handler
  zap container.sh start OSW_IMAGE=sha256:abc OSW_CONTAINER_ENV=$'# test mode\nAPP_ENV=test\n\nAUTH_ENABLED=false' GITHUB_TOKEN=runner-token
  assert_success
  assert_file_contains "$STUB_LOG" "docker network create --internal osw-zap-42-1-api" \
    "docker run -d --name osw-zap-42-1-api-target --network osw-zap-42-1-api --network-alias target --cap-drop ALL --security-opt no-new-privileges --pids-limit 512 --memory 2g --env-file $runner/osw/zap/container.env sha256:abc"
  refute_file_contains "$STUB_LOG" " -p " "--publish" "-e GITHUB" "--env GITHUB"
  assert_equal "$(cat "$runner/osw/zap/container.env")" $'APP_ENV=test\nAUTH_ENABLED=false'
  assert_equal "$(stat -c %a "$runner/osw/zap/container.env")" 600
  assert_equal "$(osw_output_get "$out" name)" osw-zap-42-1-api
}

@test "a target that stops at start-up fails the wait at once, with its exit code, log tail and the binding hint" {
  docker_handler
  zap container.sh wait STUB_TARGET_RUNNING=false STUB_TARGET_EXIT=3 OSW_READY_TIMEOUT=90
  assert_failure
  assert_output_contains "AUTH_ENABLED is not false" "The container under test stopped with exit code 3 before it served its OpenAPI document." \
    "zap-target-port (8080)" "zap-openapi-path (/openapi.json)" "must listen on 0.0.0.0" "capabilities dropped"
  assert_file_contains "$STUB_LOG" "docker logs --tail 100 osw-zap-42-1-api-target" \
    "docker run -d --name osw-zap-42-1-api-wait --network osw-zap-42-1-api --cap-drop ALL --security-opt no-new-privileges --pids-limit 512 --memory 2g -v $OSW_ACTIONS/zap/wait.py:/wait.py:ro $zap_image python3 /wait.py http://target:8080/openapi.json"
  assert_untrusted_paused "$output" "::error title=Security: zap::forged by the target"
}

# assert_untrusted_paused <text> <line>: the line is printed in the text between
# a ::stop-commands::<token> line and the ::<token>:: line that resumes commands.
assert_untrusted_paused() {
  local text=$1 line=$2 token
  token=$(sed -nE 's/^::stop-commands::(osw-[0-9a-f]{32})$/\1/p' <<<"$text")
  [[ -n $token ]] || fail "no ::stop-commands:: line with a random token in: $text"
  sed -n "/^::stop-commands::$token\$/,/^::$token::\$/p" <<<"$text" | grep -qxF -- "$line" ||
    fail "\"$line\" is not between ::stop-commands::$token and ::$token::"
}

@test "the wait succeeds when the waiter exits 0, and times out with the same hint when the document never comes" {
  docker_handler
  zap container.sh wait STUB_WAIT_RUNNING=false STUB_WAIT_EXIT=0 OSW_TARGET_PORT=9000 OSW_OPENAPI_PATH=/docs/openapi.json
  assert_success
  assert_output_contains "serves http://target:9000/docs/openapi.json"
  zap container.sh wait STUB_WAIT_RUNNING=true OSW_READY_TIMEOUT=0
  assert_failure
  assert_output_contains "did not serve an OpenAPI document at http://target:8080/openapi.json within zap-ready-timeout-seconds (0)"
}

@test "stop removes the containers and the network, even after a failed scan" {
  docker_handler
  mkdir -p "$runner/osw/zap" && : >"$runner/osw/zap/container.env"
  zap container.sh stop
  assert_success
  assert_file_contains "$STUB_LOG" "docker rm -f osw-zap-42-1-api-target osw-zap-42-1-api-wait osw-zap-42-1-api-zap" "docker network rm osw-zap-42-1-api"
  [[ ! -e $runner/osw/zap/container.env ]] || fail "the env file was left behind"
  assert_equal "$(yq '.runs.steps[-1] | [.if, .run] | join(" ")' "$OSW_ACTIONS/zap/action.yml")" "\${{ always() }} \"\${GITHUB_ACTION_PATH}/container.sh\" stop"
}

@test "the scanner runs hardened under a name stop removes, and its log cannot issue workflow commands" {
  docker_handler
  zap scan.sh scan OSW_NAME=osw-zap-42-1-api OSW_IMAGE_REF=sha256:abc
  assert_success
  assert_file_contains "$STUB_LOG" "docker run --rm --name osw-zap-42-1-api-zap --network osw-zap-42-1-api --cap-drop ALL --security-opt no-new-privileges --pids-limit 1024 --memory 6g -v $runner/osw/zap/wrk."
  assert_file_contains "$STUB_LOG" ":/zap/wrk:rw $zap_image zap.sh -cmd -silent -Xmx4g -autorun /zap/wrk/plan.yaml"
  assert_untrusted_paused "$output" "::add-mask::forged by the target"
  [[ -s $(osw_output_get "$out" document) ]] || fail "no findings document"
}

@test "the plan renders the validated port, path and time cap" {
  osw_run OSW_TARGET_PORT=8080 OSW_OPENAPI_PATH=/openapi.json OSW_MAX_MINUTES=2 "$OSW_ACTIONS/zap/scan.sh" render
  assert_success
  printf '%s\n' "$output" >"$BATS_TEST_TMPDIR/plan.yaml"
  osw_golden "$BATS_TEST_TMPDIR/plan.yaml" "$OSW_SAMPLES/zap/plan-2-minutes.golden.yaml"
  assert_equal "$(yq '.jobs[] | select(.type == "activeScan") | .parameters.maxScanDurationInMins' "$BATS_TEST_TMPDIR/plan.yaml")" 2
  assert_equal "$(yq '.jobs[0].parameters.apiUrl' "$BATS_TEST_TMPDIR/plan.yaml")" "http://target:8080/openapi.json"
}

@test "the report reduction keeps only the allow-listed fields" {
  jq -f "$OSW_ACTIONS/zap/reduce.jq" "$OSW_SAMPLES/zap/planted.zap.json" >"$BATS_TEST_TMPDIR/native.json"
  osw_golden "$BATS_TEST_TMPDIR/native.json" "$OSW_SAMPLES/zap/planted.native.golden.json"
  for field in requestHeader requestBody responseHeader responseBody otherinfo sequences insights created; do
    refute_file_contains "$BATS_TEST_TMPDIR/native.json" "\"$field\""
  done
  refute_file_contains "$BATS_TEST_TMPDIR/native.json" oswsample "Authorization"
  assert_equal "$(jq -c '.site[0].alerts[0].instances[0] | keys' "$BATS_TEST_TMPDIR/native.json")" '["attack","evidence","method","param","uri"]'
}

normalise() { # normalise <reduced report> → document
  jq --arg ref e2e-zap-planted.tar -f "$OSW_ACTIONS/zap/normalise.jq" "$1"
}

finalise() { # finalise <document> <fail-on> [prefixes json] [active json]
  jq -L "$OSW_LIB" --arg fail "$2" --argjson prefixes "${3:-[\".oss-security-workflows\"]}" --argjson active "${4:-[]}" \
    'include "findings"; finalise($prefixes; $active; "zap-fail-on"; $fail; "2026-12-01")' "$1"
}

@test "the planted report normalises to the golden document: a HIGH 90020 at GET /echo, with no path and no SARIF" {
  jq -f "$OSW_ACTIONS/zap/reduce.jq" "$OSW_SAMPLES/zap/planted.zap.json" >"$BATS_TEST_TMPDIR/native.json"
  normalise "$BATS_TEST_TMPDIR/native.json" >"$BATS_TEST_TMPDIR/pre.json"
  finalise "$BATS_TEST_TMPDIR/pre.json" HIGH >"$BATS_TEST_TMPDIR/doc.json"
  osw_golden "$BATS_TEST_TMPDIR/doc.json" "$OSW_SAMPLES/zap/planted.golden.json"
  assert_equal "$(jq -c '.findings[] | select(.rule == "90020") | [.id, .severity, .title, .location]' "$BATS_TEST_TMPDIR/doc.json")" \
    '["90020","HIGH","Remote OS Command Injection",{"endpoint":"GET /echo"}]'
  assert_equal "$(jq -c '[.gate.breached, .gate.default.breached]' "$BATS_TEST_TMPDIR/doc.json")" '[true,true]'
  run jq -r -L "$OSW_LIB" 'include "findings"; schema_problems[]' "$BATS_TEST_TMPDIR/doc.json"
  assert_equal "$output" ""
}

@test "ZAP risk maps onto the shared scale; informational and false-positive alerts are UNKNOWN" {
  jq '.site[0].alerts = [
      {pluginid: "1", alertRef: "1", alert: "high", riskcode: "3", confidence: "2", instances: [{uri: "http://target:8080/a?x=1#f", method: "POST"}]},
      {pluginid: "2", alertRef: "2-1", alert: "medium", riskcode: "2", confidence: "3", instances: [{uri: "http://target:8080/b", method: "GET"}]},
      {pluginid: "3", alertRef: "3", alert: "low", riskcode: "1", confidence: "1", instances: [{uri: "http://target:8080", method: "GET"}]},
      {pluginid: "4", alertRef: "4", alert: "info", riskcode: "0", confidence: "2", instances: []},
      {pluginid: "5", alertRef: "5", alert: "false positive", riskcode: "3", confidence: "0", instances: [{uri: "http://target:8080/c", method: "GET"}]}]' \
    "$OSW_SAMPLES/zap/clean.zap.json" | jq -f "$OSW_ACTIONS/zap/reduce.jq" >"$BATS_TEST_TMPDIR/native.json"
  run normalise "$BATS_TEST_TMPDIR/native.json"
  assert_equal "$(jq -c '[.findings[] | [.id, .aliases, .severity, .location.endpoint]]' <<<"$output")" \
    '[["1",[],"HIGH","POST /a"],["2-1",["2"],"MEDIUM","GET /b"],["3",[],"LOW","GET /"],["4",[],"UNKNOWN","GET /"],["5",[],"UNKNOWN","GET /c"]]'
}

@test "an exclusion by rule ID or alert reference excludes the alert, and exclude-paths never matches an endpoint" {
  jq -f "$OSW_ACTIONS/zap/reduce.jq" "$OSW_SAMPLES/zap/planted.zap.json" | jq --arg ref x -f "$OSW_ACTIONS/zap/normalise.jq" >"$BATS_TEST_TMPDIR/pre.json"
  run finalise "$BATS_TEST_TMPDIR/pre.json" HIGH '["echo", "GET /echo", ".oss-security-workflows"]' '[{"id": "90020", "until": "2026-12-31", "reason": "accepted"}]'
  assert_equal "$(jq -c '[(.findings[] | select(.rule == "90020") | .excluded.by), .gate.breached]' <<<"$output")" '["exclusion",false]'
  run finalise "$BATS_TEST_TMPDIR/pre.json" HIGH '["echo", ".oss-security-workflows"]'
  assert_equal "$(jq -c '[.findings[].excluded] | unique' <<<"$output")" '[null]'
}

@test "the clean report has no alert, so it passes even a MEDIUM gate" {
  jq -f "$OSW_ACTIONS/zap/reduce.jq" "$OSW_SAMPLES/zap/clean.zap.json" | jq --arg ref x -f "$OSW_ACTIONS/zap/normalise.jq" >"$BATS_TEST_TMPDIR/pre.json"
  assert_equal "$(finalise "$BATS_TEST_TMPDIR/pre.json" MEDIUM | jq -c '[(.findings | length), .gate.breached]')" '[0,false]'
}
