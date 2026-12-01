#!/usr/bin/env bash
# The ZAP API scan: renders plan.template.yaml with the validated port, path and
# time cap, runs the pinned ZAP image on the internal network with -silent (no
# update checks), then reduces its report to an allow-list (reduce.jq) and
# normalises it (normalise.jq). ZAP sends no credentials. ZAP parses the
# untrusted target's answers, so it runs hardened like the target, with a
# 4 GiB heap inside a 6 GiB memory limit (zap.sh would otherwise size the heap
# from the host's memory), and a name that container.sh stop removes when the
# job is cancelled mid-scan. Its log is printed with workflow commands paused.
#
# Exact command (sample tests/samples/zap/planted.zap.json):
#   docker run --rm --name <name>-zap --network <name> --cap-drop ALL
#     --security-opt no-new-privileges --pids-limit 1024 --memory 6g
#     -v <wrk>:/zap/wrk:rw <zap image> zap.sh -cmd -silent -Xmx4g -autorun /zap/wrk/plan.yaml
#
# Exit codes: 0 and 2 mean the plan finished (2 with plan warnings); anything
# else is a scan error.
#
# Usage: scan.sh render | scan
#
# Reads:  OSW_NAME (from container.sh start), OSW_TARGET_PORT, OSW_OPENAPI_PATH,
#         OSW_MAX_MINUTES, OSW_IMAGE_REF (the target, for the document),
#         RUNNER_TEMP.
# Writes: render: the plan on stdout; scan: outputs document and native.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/zap-image.sh
source "$script_dir/zap-image.sh"

temp="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/zap"

render() {
  local plan
  plan=$(<"$script_dir/plan.template.yaml")
  plan=${plan//@PORT@/${OSW_TARGET_PORT:-8080}}
  plan=${plan//@PATH@/${OSW_OPENAPI_PATH:-/openapi.json}}
  plan=${plan//@MAX_MINUTES@/${OSW_MAX_MINUTES:-10}}
  printf '%s\n' "$plan"
}

cmd_scan() {
  local name=${OSW_NAME:?OSW_NAME is required} wrk status=0 zap_image
  mkdir -p "$temp"
  zap_image=$(osw_zap_image)
  wrk=$(mktemp -d "$temp/wrk.XXXXXX")
  chmod 0777 "$wrk" # ZAP runs as UID 1000, whose home in the image holds its state
  render >"$wrk/plan.yaml"
  docker run --rm --name "$name-zap" --network "$name" \
    --cap-drop ALL --security-opt no-new-privileges --pids-limit 1024 --memory 6g \
    -v "$wrk:/zap/wrk:rw" "$zap_image" \
    zap.sh -cmd -silent -Xmx4g -autorun /zap/wrk/plan.yaml >"$temp/zap.log" 2>&1 || status=$?
  echo "::group::ZAP log"
  osw_print_untrusted <"$temp/zap.log"
  echo "::endgroup::"
  case $status in
    0) ;;
    2) osw_warn "ZAP finished its plan with warnings; see the ZAP log." "Security: zap" ;;
    *) osw_die "ZAP failed with exit code $status. This is a scan error, not a finding." "Security: zap" ;;
  esac
  [[ -s $wrk/zap.json ]] || osw_die "ZAP wrote no report." "Security: zap"
  jq -f "$script_dir/reduce.jq" "$wrk/zap.json" >"$temp/native.json"
  jq --arg ref "${OSW_IMAGE_REF:-}" -f "$script_dir/normalise.jq" "$temp/native.json" >"$temp/document.json"
  rm -rf "$wrk"
  osw_summary "ZAP scanned the API at \`${OSW_OPENAPI_PATH:-/openapi.json}\` on port ${OSW_TARGET_PORT:-8080} of \`${OSW_IMAGE_REF:-the image}\`, with an active scan of at most ${OSW_MAX_MINUTES:-10} minutes."
  osw_output document "$temp/document.json"
  osw_output native "$temp/native.json"
}

case ${1:-scan} in
  render) render ;;
  scan) cmd_scan ;;
  *) osw_die "usage: scan.sh render | scan" ;;
esac
