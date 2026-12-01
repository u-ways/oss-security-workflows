# shellcheck shell=bash
# shellcheck disable=SC2034 # the OSW_AUTH_* variables are read by the scripts that source this file
# The registry credential choice shared by every step that reads a registry
# image (the syft image SBOM and the ZAP pull): REGISTRY_USERNAME and
# REGISTRY_PASSWORD when both are set, otherwise the job token for ghcr.io,
# otherwise none. Callers keep the chosen values in their own step only.
# Source it after common.sh; it defines functions only.
#
# Reads:  REGISTRY_USERNAME, REGISTRY_PASSWORD, OSW_ACTOR, OSW_TOKEN.
# Writes: OSW_AUTH_SOURCE (secrets, token or anonymous), OSW_AUTH_USERNAME,
#         OSW_AUTH_PASSWORD; a warning when only one secret is set.

# osw_registry_auth <host>: choose the credentials for one registry host.
osw_registry_auth() {
  local host=$1
  OSW_AUTH_SOURCE=anonymous
  OSW_AUTH_USERNAME=""
  OSW_AUTH_PASSWORD=""
  if [[ -n ${REGISTRY_USERNAME:-} && -n ${REGISTRY_PASSWORD:-} ]]; then
    OSW_AUTH_SOURCE=secrets
    OSW_AUTH_USERNAME=$REGISTRY_USERNAME
    OSW_AUTH_PASSWORD=$REGISTRY_PASSWORD
    return 0
  fi
  if [[ -n ${REGISTRY_USERNAME:-} || -n ${REGISTRY_PASSWORD:-} ]]; then
    osw_warn "Only one of REGISTRY_USERNAME and REGISTRY_PASSWORD is set; both are needed, so neither is used."
  fi
  if [[ $host == ghcr.io && -n ${OSW_TOKEN:-} ]]; then
    OSW_AUTH_SOURCE=token
    OSW_AUTH_USERNAME=${OSW_ACTOR:-github-actions}
    OSW_AUTH_PASSWORD=$OSW_TOKEN
  fi
  return 0
}

# osw_registry_denied <log file>: true when a registry log reads as a refusal.
osw_registry_denied() {
  grep -qiE '401|403|unauthori[sz]ed|denied|forbidden' "$1"
}

# osw_registry_denied_hint <tool> <image>: the error for a refused read.
osw_registry_denied_hint() {
  printf 'The registry refused to let %s read %s. For a private image on ghcr.io, grant packages: read to the calling job; for another registry, pass REGISTRY_USERNAME and REGISTRY_PASSWORD.' "$1" "$2"
}
