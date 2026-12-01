#!/usr/bin/env bash
# The container under test, isolated: an --internal Docker network, no
# published port, all capabilities dropped, no-new-privileges, at most 512
# processes and 2 GiB of memory, and no environment from the runner apart from
# the validated zap-container-env lines. The readiness waiter runs with the
# same limits. Names carry the run ID, the attempt and the slug, so a crashed
# job on a persistent runner cannot collide with the next one. The target's
# log is printed with workflow commands paused (osw_print_untrusted).
#
#   start  create the network and start the target
#   wait   start a waiter from the pinned ZAP image on the same network, and
#          fail early when the target stops, or after the readiness timeout
#   stop   remove the target, the waiter, the scanner (scan.sh) and the
#          network (runs always)
#
# Usage: container.sh start | wait | stop
#
# Reads:  OSW_IMAGE (start), OSW_CONTAINER_ENV (start), OSW_TARGET_PORT,
#         OSW_OPENAPI_PATH, OSW_READY_TIMEOUT (wait), OSW_SLUG, GITHUB_RUN_ID,
#         GITHUB_RUN_ATTEMPT, GITHUB_ACTION_PATH (wait.py), RUNNER_TEMP,
#         OSW_POLL_SECONDS (default 2).
# Writes: output name (start); errors with the target's log tail, and the
#         reason in $RUNNER_TEMP/osw/zap/wait.error when the wait fails.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$script_dir/../lib/common.sh"
# shellcheck source=SCRIPTDIR/zap-image.sh
source "$script_dir/zap-image.sh"

name="osw-zap-${GITHUB_RUN_ID:-0}-${GITHUB_RUN_ATTEMPT:-1}-${OSW_SLUG:-default}"
temp="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/zap"
port=${OSW_TARGET_PORT:-8080}
path=${OSW_OPENAPI_PATH:-/openapi.json}

cmd_start() {
  local image=${OSW_IMAGE:?OSW_IMAGE is required} env_file="$temp/container.env" line
  mkdir -p "$temp"
  (
    umask 077
    : >"$env_file"
    while IFS= read -r line || [[ -n $line ]]; do
      line=${line%$'\r'}
      [[ -z $(osw_trim "$line") || $(osw_trim "$line") == '#'* ]] && continue
      [[ $line =~ ^[A-Za-z_][A-Za-z0-9_]*=.*$ ]] || osw_die "zap-container-env holds a line that is not NAME=value." "Security: zap-container-env"
      case ${line%%=*} in GITHUB_* | RUNNER_* | ACTIONS_*) osw_die "zap-container-env sets a reserved name." "Security: zap-container-env" ;; esac
      printf '%s\n' "$line" >>"$env_file"
    done <<<"${OSW_CONTAINER_ENV:-}"
  )
  docker network create --internal "$name" >/dev/null
  docker run -d --name "$name-target" --network "$name" --network-alias target \
    --cap-drop ALL --security-opt no-new-privileges --pids-limit 512 --memory 2g \
    --env-file "$env_file" "$image" >/dev/null
  osw_output name "$name"
  echo "Started the image under test as $name-target on the internal network $name."
}

# fail_wait <why>: the readiness error, with the target's last 100 log lines.
# The reason is also kept in wait.error for the action tests.
fail_wait() {
  mkdir -p "$temp"
  printf '%s\n' "$1" >"$temp/wait.error"
  echo "::group::The last 100 log lines of the container under test"
  { docker logs --tail 100 "$name-target" 2>&1 || true; } | osw_print_untrusted
  echo "::endgroup::"
  osw_die "$1 Check zap-target-port ($port) and zap-openapi-path ($path): the app must listen on 0.0.0.0, not 127.0.0.1, and must start with all capabilities dropped (an entrypoint that switches user with gosu, su-exec or chown cannot)." "Security: zap"
}

cmd_wait() {
  local timeout=${OSW_READY_TIMEOUT:-90} poll=${OSW_POLL_SECONDS:-2} waited=0 running code
  local action_path=${GITHUB_ACTION_PATH:-$script_dir}
  docker run -d --name "$name-wait" --network "$name" \
    --cap-drop ALL --security-opt no-new-privileges --pids-limit 512 --memory 2g \
    -v "$action_path/wait.py:/wait.py:ro" "$(osw_zap_image)" python3 /wait.py "http://target:$port$path" >/dev/null
  while :; do
    running=$(docker inspect -f '{{.State.Running}}' "$name-target" 2>/dev/null || echo false)
    if [[ $running != true ]]; then
      code=$(docker inspect -f '{{.State.ExitCode}}' "$name-target" 2>/dev/null || echo unknown)
      fail_wait "The container under test stopped with exit code $code before it served its OpenAPI document."
    fi
    if [[ $(docker inspect -f '{{.State.Running}}' "$name-wait" 2>/dev/null || echo false) != true ]]; then
      code=$(docker inspect -f '{{.State.ExitCode}}' "$name-wait" 2>/dev/null || echo 1)
      if [[ $code == 0 ]]; then
        echo "The container under test serves http://target:$port$path after about ${waited}s."
        return 0
      fi
      fail_wait "The readiness waiter failed with exit code $code."
    fi
    if ((waited >= timeout)); then
      fail_wait "The container under test did not serve an OpenAPI document at http://target:$port$path within zap-ready-timeout-seconds ($timeout)."
    fi
    sleep "$poll"
    waited=$((waited + poll))
  done
}

cmd_stop() {
  docker rm -f "$name-target" "$name-wait" "$name-zap" >/dev/null 2>&1 || true
  docker network rm "$name" >/dev/null 2>&1 || true
  rm -f "$temp/container.env"
  echo "Removed the containers and the network $name."
}

case ${1:-} in
  start) cmd_start ;;
  wait) cmd_wait ;;
  stop) cmd_stop ;;
  *) osw_die "usage: container.sh start | wait | stop" ;;
esac
