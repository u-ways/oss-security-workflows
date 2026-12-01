# shellcheck shell=bash
# Report artifacts: one file per artifact, named like the file, uploaded without
# archiving. Names are registered per job, and after every upload the run's
# artifacts with that name are listed, because an unarchived upload does not
# refuse a name that already exists (spike S3). Source it; it defines functions.
#
# Reads:  RUNNER_TEMP (registry location), GITHUB_REPOSITORY, GITHUB_RUN_ID,
#         GITHUB_RUN_ATTEMPT, GH_TOKEN (for gh api).
# Writes: $RUNNER_TEMP/osw/artifact-names (the registry).

osw_artifact_registry() { printf '%s/osw/artifact-names' "${RUNNER_TEMP:-${TMPDIR:-/tmp}}"; }

# osw_artifact_register <name>: fails when the name is already used in this job.
osw_artifact_register() {
  local name=$1 registry
  registry=$(osw_artifact_registry)
  mkdir -p "$(dirname "$registry")"
  touch "$registry"
  if grep -qxF -- "$name" "$registry"; then
    osw_error "The artifact name $name is already used in this job. Each call of security.yml in one workflow run needs its own artifact-slug."
    return 1
  fi
  printf '%s\n' "$name" >>"$registry"
}

# osw_artifact_stage <source file> <staging dir> <name>: copies the file so the
# unarchived artifact takes the name.
osw_artifact_stage() {
  mkdir -p "$2"
  cp "$1" "$2/$3"
  printf '%s' "$2/$3"
}

# osw_artifact_check <name> <artifact id> <upload outcome>: prints one of
#   ok             the upload succeeded and no other artifact has the name
#   duplicate      another artifact with the name was created in this run attempt
#   earlier        another artifact with the name came from an earlier attempt
#   upload-failed  the upload failed and no other artifact has the name
#   api-error      the artifacts could not be listed
osw_artifact_check() {
  local name=$1 id=$2 outcome=$3 artifacts started
  if [[ -z ${GITHUB_REPOSITORY:-} || -z ${GITHUB_RUN_ID:-} ]]; then
    [[ $outcome == success ]] && printf 'ok' || printf 'upload-failed'
    return 0
  fi
  if ! artifacts=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/artifacts?name=$name&per_page=100" 2>/dev/null) ||
    ! started=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/${GITHUB_RUN_ATTEMPT:-1}" --jq '.run_started_at' 2>/dev/null); then
    printf 'api-error'
    return 0
  fi
  jq -r --arg name "$name" --arg id "$id" --arg started "$started" --arg outcome "$outcome" '
    [.artifacts[]? | select(.name == $name and ((.id | tostring) != $id))] as $others
    | if ($others | map(select(.created_at >= $started)) | length) > 0 then "duplicate"
      elif ($others | length) > 0 then "earlier"
      elif $outcome != "success" then "upload-failed"
      else "ok" end' <<<"$artifacts"
}
