#!/usr/bin/env bash
# Checks, verifies and pins versions.json, the only file that names a tool
# version or digest.
#
# Usage: scripts/versions.sh check
#        scripts/versions.sh verify [tool...]
#        scripts/versions.sh pin [tool...]
#
#   check   Offline. Validates the file's shape and fails when a pinned version
#           or digest is written anywhere else in the actions, workflows or
#           scripts, or when a fixture Dockerfile under tests/fixtures names an
#           image digest (fixture base images come from versions.json).
#   verify  Online. Each digest must equal the digest GitHub reports for the
#           release asset (or a fresh download when GitHub reports none, as for
#           source archives), and each release must be at least
#           OSW_MIN_AGE_DAYS old. Each image digest must resolve in its
#           registry, and the linux/amd64 image behind it must have been
#           created at least OSW_MIN_AGE_DAYS ago (version tags are rebuilt
#           after their release). A tag that now names another digest is a
#           warning, not a failure: the pin stays valid until it is moved.
#           Names may be tools or images; no names means all of both.
#   pin     Online. Writes the digest of every tool and image for the version
#           written in the file.
#
# Reads:  OSW_VERSIONS_FILE (default: versions.json), OSW_REPO_ROOT (default: the
#         repository), OSW_NOW (epoch seconds; default: now), OSW_MIN_AGE_DAYS
#         (default: 7), GH_TOKEN (for gh api).
# Writes: versions.json (pin only); errors on stderr as workflow annotations.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=${OSW_REPO_ROOT:-$(cd "$script_dir/.." && pwd)}
versions_file=${OSW_VERSIONS_FILE:-$repo_root/versions.json}
min_age_days=${OSW_MIN_AGE_DAYS:-7}
# shellcheck source=SCRIPTDIR/../.github/actions/lib/common.sh
source "$script_dir/../.github/actions/lib/common.sh"

errors=0
fail() {
  osw_error "$1" "Versions"
  errors=$((errors + 1))
}

expand() { # expand <template> <version>
  local template=$1 version=$2
  printf '%s' "${template//\{version\}/$version}"
}

tool_names() {
  local name
  if [[ $# -eq 0 ]]; then
    jq -r '.tools | keys[]' "$versions_file"
    return
  fi
  for name in "$@"; do
    jq -e --arg n "$name" '.images[$n] != null' "$versions_file" >/dev/null || printf '%s\n' "$name"
  done
}

image_names() {
  local name
  if [[ $# -eq 0 ]]; then
    jq -r '.images // {} | keys[]' "$versions_file"
    return
  fi
  for name in "$@"; do
    jq -e --arg n "$name" '.images[$n] != null' "$versions_file" >/dev/null && printf '%s\n' "$name"
  done
  return 0
}

check_schema() {
  local problems
  problems=$(jq -r '
    def bad($n; $msg): "\($n): \($msg)";
    (if (.tools | type) != "object" then ["tools must be an object"] else [] end)
    + [ .tools // {} | to_entries[] | .key as $n | .value as $t |
        (if ($t.role | IN("scanner", "dev")) then empty else bad($n; "role must be scanner or dev") end),
        (if ($t.version | type) == "string" and ($t.version | test("^[0-9]+(\\.[0-9]+)*$")) then empty else bad($n; "version must be a plain version such as 1.2.3") end),
        (if ($t.sha256 | type) == "string" and ($t.sha256 | test("^[0-9a-f]{64}$")) then empty else bad($n; "sha256 must be 64 lower-case hex characters") end),
        (if ($t.binary | type) == "string" and ($t.binary != "") then empty else bad($n; "binary is required") end),
        (if ($t["version-command"] | type) == "array" and ($t["version-command"] | length) >= 1 then empty else bad($n; "version-command must be a non-empty array") end),
        (if ($t.repository | type) == "string" and ($t.repository | test("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")) then empty else bad($n; "repository must be owner/name") end),
        (if (($t.asset != null) != ($t.url != null)) then empty else bad($n; "exactly one of asset and url is required") end),
        (if $t.url == null or ($t.url | startswith("https://")) then empty else bad($n; "url must use https") end)
      ]
    + [ .images // {} | to_entries[] | .key as $n | .value as $i |
        (if ($i.image | type) == "string" and ($i.image | test("^[a-z0-9.-]+(:[0-9]+)?/[a-z0-9._/-]+$")) then empty else bad($n; "image must be registry/repository") end),
        (if ($i.version | type) == "string" and ($i.version != "") then empty else bad($n; "version is required") end),
        (if ($i.digest | type) == "string" and ($i.digest | test("^sha256:[0-9a-f]{64}$")) then empty else bad($n; "digest must be sha256:<64 hex>") end)
      ]
    | .[]' "$versions_file") || {
    fail "versions.json is not valid JSON."
    return
  }
  local line
  while IFS= read -r line; do
    if [[ -n $line ]]; then fail "versions.json: $line"; fi
  done <<<"$problems"
}

# Every place outside versions.json where a pin must never be written: the
# actions, workflows and tool configurations under .github, the scripts and the
# justfile.
pin_search_paths() {
  local p
  for p in .github/actions .github/workflows .github/actionlint.yaml .github/zizmor.yml scripts justfile tests/e2e; do
    if [[ -e $repo_root/$p ]]; then printf '%s\n' "$repo_root/$p"; fi
  done
}

check_stray_pins() {
  local -a paths patterns=() labels=()
  mapfile -t paths < <(pin_search_paths)
  [[ ${#paths[@]} -gt 0 ]] || return 0
  local name version asset sha binary
  while IFS=$'\x1f' read -r name version asset sha binary; do
    local escaped=${version//./\\.}
    patterns+=("$sha")
    labels+=("$name digest")
    if [[ -n $asset && $asset == *"{version}"* ]]; then
      local expanded
      expanded=$(expand "$asset" "$version")
      patterns+=("${expanded//./\\.}")
      labels+=("$name asset")
    fi
    patterns+=("(^|[^A-Za-z0-9])(${name}|${binary})[ _@/:=-]+v?${escaped}([^0-9.]|\$)")
    labels+=("$name $version")
  done < <(jq -r '.tools | to_entries[] | [.key, .value.version, (.value.asset // ""), .value.sha256, .value.binary] | join("\u001f")' "$versions_file")
  local image digest
  while IFS=$'\x1f' read -r name image version digest; do
    patterns+=("${digest#sha256:}")
    labels+=("$name digest")
    patterns+=("${image//./\\.}:${version//./\\.}")
    labels+=("$name image")
  done < <(jq -r '.images // {} | to_entries[] | [.key, .value.image, .value.version, .value.digest] | join("\u001f")' "$versions_file")

  local i hits hit
  for i in "${!patterns[@]}"; do
    hits=$(grep -rniIE --exclude=versions.json -- "${patterns[$i]}" "${paths[@]}" 2>/dev/null || true)
    while IFS= read -r hit; do
      [[ -n $hit ]] || continue
      fail "${hit%%:*}:$(cut -d: -f2 <<<"$hit"): ${labels[$i]} is pinned outside versions.json; read it from versions.json instead."
    done <<<"$hits"
  done
}

# The all-zero digest in the IaC fixture is lint test data, not a pin.
check_fixture_digests() {
  local hits hit
  [[ -d $repo_root/tests/fixtures ]] || return 0
  hits=$(find "$repo_root/tests/fixtures" -type f -name 'Dockerfile*' -exec grep -HnE 'sha256:[0-9a-f]{64}' {} + 2>/dev/null |
    grep -vE 'sha256:0{64}' || true)
  while IFS= read -r hit; do
    [[ -n $hit ]] || continue
    fail "${hit%%:*}:$(cut -d: -f2 <<<"$hit"): a fixture Dockerfile names an image digest; take the base image from versions.json with ARG BASE_IMAGE instead."
  done <<<"$hits"
}

cmd_check() {
  check_schema
  if [[ $errors -eq 0 ]]; then
    check_stray_pins
    check_fixture_digests
  fi
  if [[ $errors -gt 0 ]]; then
    echo "versions.json check failed with $errors error(s)." >&2
    exit 1
  fi
  echo "versions.json is valid and no pin is written elsewhere."
}

now_epoch() { printf '%s' "${OSW_NOW:-$(date -u +%s)}"; }

# release_json <repository> <tag>
release_json() {
  gh api "repos/$1/releases/tags/$2"
}

download_digest() { # download_digest <url>
  local tmp
  tmp=$(mktemp)
  if ! curl --fail --silent --show-error --location --proto '=https' --retry 3 --output "$tmp" "$1"; then
    rm -f "$tmp"
    return 1
  fi
  sha256sum "$tmp" | cut -d' ' -f1
  rm -f "$tmp"
}

# tool_fields <name>: repository, version, tag, asset, url, sha256 (tab-separated, expanded)
tool_fields() {
  jq -r --arg n "$1" '.tools[$n] | [.repository, .version, (.tag // "v{version}"), (.asset // ""), (.url // ""), .sha256] | join("\u001f")' "$versions_file"
}

# upstream_digest <name>: prints "<digest>\t<published_at>"
upstream_digest() {
  local name=$1 repository version tag asset url sha release published digest
  IFS=$'\x1f' read -r repository version tag asset url sha < <(tool_fields "$name")
  tag=$(expand "$tag" "$version")
  asset=$(expand "$asset" "$version")
  url=$(expand "$url" "$version")
  release=$(release_json "$repository" "$tag") || {
    echo "release $tag of $repository was not found" >&2
    return 1
  }
  published=$(jq -r '.published_at // empty' <<<"$release")
  digest=""
  if [[ -n $asset ]]; then
    digest=$(jq -r --arg a "$asset" '.assets[]? | select(.name == $a) | .digest // empty' <<<"$release")
    digest=${digest#sha256:}
    if [[ -z $digest ]]; then
      if [[ -z $(jq -r --arg a "$asset" '.assets[]? | select(.name == $a) | .name' <<<"$release") ]]; then
        echo "release $tag of $repository has no asset $asset" >&2
        return 1
      fi
      url="https://github.com/$repository/releases/download/$tag/$asset"
    fi
  fi
  if [[ -z $digest ]]; then
    digest=$(download_digest "$url") || {
      echo "could not download $url" >&2
      return 1
    }
  fi
  printf '%s\t%s\n' "$digest" "$published"
}

# registry_split <image>: "<host> <repository path>", with Docker Hub's API host.
registry_split() {
  local image=$1 host path
  host=${image%%/*}
  path=${image#*/}
  if [[ $host == docker.io ]]; then
    host=registry-1.docker.io
  elif [[ $host != *.* && $host != *:* ]]; then
    host=registry-1.docker.io
    path=$image
  fi
  printf '%s %s' "$host" "$path"
}

# registry_token <host> <path>: an anonymous pull token, empty when the
# registry asks for none.
registry_token() {
  local host=$1 path=$2 headers auth realm service
  headers=$(curl --silent --show-error --location --proto '=https' --output /dev/null --dump-header - "https://$host/v2/") || return 1
  grep -qiE '^HTTP/[0-9.]+ 401' <<<"$headers" || return 0
  auth=$(grep -i '^www-authenticate:' <<<"$headers" | tail -n1 | tr -d '\r')
  realm=$(sed -nE 's/.*realm="([^"]+)".*/\1/p' <<<"$auth")
  service=$(sed -nE 's/.*service="([^"]+)".*/\1/p' <<<"$auth")
  curl --fail --silent --show-error --proto '=https' --get --data-urlencode "service=$service" \
    --data-urlencode "scope=repository:$path:pull" "$realm" | jq -r '.token // .access_token'
}

# registry_get <host> <path> <api path> <accept> <token>: one registry API document.
registry_get() {
  local -a auth=()
  [[ -z $5 ]] || auth=(-H "Authorization: Bearer $5")
  curl --fail --silent --show-error --location --proto '=https' -H "Accept: $4" "${auth[@]}" "https://$1/v2/$2/$3"
}

# image_created <image> <digest>: the created date of the linux/amd64 image
# behind the digest (an index digest resolves to its linux/amd64 manifest).
image_created() {
  local image=$1 digest=$2 host path token manifest platform config
  local accept='application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'
  read -r host path <<<"$(registry_split "$image")"
  token=$(registry_token "$host" "$path") || return 1
  manifest=$(registry_get "$host" "$path" "manifests/$digest" "$accept" "$token") || return 1
  platform=$(jq -r '[.manifests[]? | select(.platform.os == "linux" and .platform.architecture == "amd64")][0].digest // empty' <<<"$manifest")
  if [[ -n $platform ]]; then
    manifest=$(registry_get "$host" "$path" "manifests/$platform" "$accept" "$token") || return 1
  fi
  config=$(jq -r '.config.digest // empty' <<<"$manifest")
  [[ -n $config ]] || return 1
  registry_get "$host" "$path" "blobs/$config" '*/*' "$token" | jq -r '.created // empty'
}

# registry_digest <image> <tag>: the registry's manifest digest for image:tag.
registry_digest() {
  local image=$1 tag=$2 host path url headers auth realm service scope token
  read -r host path <<<"$(registry_split "$image")"
  url="https://$host/v2/$path/manifests/$tag"
  local accept='application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json'
  headers=$(curl --silent --show-error --location --proto '=https' --head -H "Accept: $accept" "$url") || return 1
  if grep -qiE '^HTTP/[0-9.]+ 401' <<<"$headers"; then
    auth=$(grep -i '^www-authenticate:' <<<"$headers" | tail -n1 | tr -d '\r')
    realm=$(sed -nE 's/.*realm="([^"]+)".*/\1/p' <<<"$auth")
    service=$(sed -nE 's/.*service="([^"]+)".*/\1/p' <<<"$auth")
    scope=$(sed -nE 's/.*scope="([^"]+)".*/\1/p' <<<"$auth")
    token=$(curl --fail --silent --show-error --proto '=https' --get --data-urlencode "service=$service" --data-urlencode "scope=$scope" "$realm" | jq -r '.token // .access_token') || return 1
    headers=$(curl --fail --silent --show-error --location --proto '=https' --head -H "Accept: $accept" -H "Authorization: Bearer $token" "$url") || return 1
  fi
  grep -i '^docker-content-digest:' <<<"$headers" | tail -n1 | tr -d '\r' | awk '{print $2}'
}

cmd_verify() {
  local now name pinned result digest published published_epoch age_days
  now=$(now_epoch)
  while IFS= read -r name; do
    pinned=$(jq -r --arg n "$name" '.tools[$n].sha256 // empty' "$versions_file")
    if [[ -z $pinned ]]; then
      fail "$name is not a tool in versions.json."
      continue
    fi
    if ! result=$(upstream_digest "$name"); then
      fail "$name: could not read its release from GitHub."
      continue
    fi
    IFS=$'\t' read -r digest published <<<"$result"
    if [[ $digest != "$pinned" ]]; then
      fail "$name: versions.json pins $pinned but the release asset is $digest. Run just pin-versions."
    fi
    if [[ -n $published ]]; then
      published_epoch=$(date -u -d "$published" +%s)
      age_days=$(((now - published_epoch) / 86400))
      if ((now - published_epoch < min_age_days * 86400)); then
        fail "$name: release published ${published%%T*} is $age_days day(s) old; pins must be at least $min_age_days days old."
      fi
    fi
    if [[ $digest == "$pinned" ]]; then echo "ok $name"; fi
  done < <(tool_names "$@")

  # An image pin is its digest: it must resolve and be old enough. A version
  # tag that upstream rebuilt since the pin is only a warning, so a rebuild
  # never blocks pull requests; Renovate or just pin-versions moves the pin.
  local image version digest_pinned digest_live created created_epoch live_created
  while IFS= read -r name; do
    IFS=$'\x1f' read -r image version digest_pinned < <(jq -r --arg n "$name" '.images[$n] | [.image, .version, .digest] | join("\u001f")' "$versions_file")
    if ! created=$(image_created "$image" "$digest_pinned") || [[ -z $created ]]; then
      fail "$name: could not read the linux/amd64 image behind the pinned digest $image@$digest_pinned, or its creation date, from its registry."
      continue
    fi
    created_epoch=$(date -u -d "$created" +%s)
    if ((now - created_epoch < min_age_days * 86400)); then
      fail "$name: the image $image:$version behind the pinned digest was created ${created%%T*}, $(((now - created_epoch) / 86400)) day(s) ago; pins must be at least $min_age_days days old."
      continue
    fi
    if ! digest_live=$(registry_digest "$image" "$version") || [[ -z $digest_live ]]; then
      osw_warn "$name: could not read the tag $image:$version from its registry; the pinned digest still resolves." "Versions"
    elif [[ $digest_live != "$digest_pinned" ]]; then
      live_created=$(image_created "$image" "$digest_live" 2>/dev/null) || live_created=""
      osw_warn "$name: upstream rebuilt $image:$version as $digest_live${live_created:+ (created ${live_created%%T*})}; versions.json keeps $digest_pinned, which still resolves. Run just pin-versions once the new image is $min_age_days days old." "Versions"
    fi
    echo "ok $name"
  done < <(image_names "$@")

  if [[ $errors -gt 0 ]]; then
    echo "versions.json verification failed with $errors error(s)." >&2
    exit 1
  fi
}

cmd_pin() {
  local name result digest published tmp
  while IFS= read -r name; do
    result=$(upstream_digest "$name") || {
      fail "$name: could not read its release from GitHub."
      continue
    }
    IFS=$'\t' read -r digest published <<<"$result"
    tmp=$(mktemp)
    jq --indent 2 --arg n "$name" --arg d "$digest" '.tools[$n].sha256 = $d' "$versions_file" >"$tmp"
    mv "$tmp" "$versions_file"
    echo "pinned $name $digest (published ${published%%T*})"
  done < <(tool_names "$@")
  if [[ $# -eq 0 ]]; then
    local image version digest_live
    while IFS=$'\x1f' read -r name image version; do
      digest_live=$(registry_digest "$image" "$version") || {
        fail "$name: could not read $image:$version from its registry."
        continue
      }
      tmp=$(mktemp)
      jq --indent 2 --arg n "$name" --arg d "$digest_live" '.images[$n].digest = $d' "$versions_file" >"$tmp"
      mv "$tmp" "$versions_file"
      echo "pinned $name $digest_live"
    done < <(jq -r '.images // {} | to_entries[] | [.key, .value.image, .value.version] | join("\u001f")' "$versions_file")
  fi
  [[ $errors -eq 0 ]] || exit 1
}

case ${1:-} in
  check) cmd_check ;;
  verify)
    shift
    cmd_verify "$@"
    ;;
  pin)
    shift
    cmd_pin "$@"
    ;;
  *)
    echo "usage: scripts/versions.sh check | verify [tool...] | pin [tool...]" >&2
    exit 2
    ;;
esac
