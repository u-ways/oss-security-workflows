#!/usr/bin/env bash
# Lockfile coverage for the SCA scan (D8). In "lockfiles" mode it finds the
# dependency manifests under the working directory (pruning .git, node_modules,
# .venv, venv, vendor, __pycache__, every exclude-paths entry and
# .oss-security-workflows) and fails when one that declares dependencies has no
# lockfile in its directory or an ancestor inside the working directory: syft
# scans only the working directory, so a lockfile above it (a workspace root)
# fails with a hint to scan from there. In "packages"
# mode it fails when a manifest declares dependencies but the SBOM holds no
# dependency packages (packages other than the projects the manifests name).
# With OSW_REQUIRE_LOCKFILES=false both only warn. Ecosystems that resolve
# transitive dependencies only with a build (Maven, Gradle without a lockfile,
# Cargo, .NET) always warn.
#
# Reads:  OSW_DETECT_MODE (lockfiles|packages), OSW_WORKING_DIRECTORY,
#         OSW_EXCLUDE_PATHS, OSW_REQUIRE_LOCKFILES, OSW_PACKAGES (packages mode:
#         the syft normaliser's output).
# Writes: error and warning annotations; a summary line.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$script_dir/../lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/paths.sh
source "$script_dir/../lib/paths.sh"

wd=$(osw_path_normalise "${OSW_WORKING_DIRECTORY:-.}")
strict=true
[[ ${OSW_REQUIRE_LOCKFILES:-true} == false ]] && strict=false
problems=0

report() { # report <message>: an error, or a warning when lockfiles are not required
  if [[ $strict == true ]]; then
    osw_error "$1" "Security: SCA"
    problems=$((problems + 1))
  else
    osw_warn "$1 (sca-require-lockfiles is false, so this only warns)" "Security: SCA"
  fi
}

# manifests: every manifest path, repository-relative, outside pruned directories.
manifests() {
  local -a prune=(-name .git -o -name node_modules -o -name .venv -o -name venv -o -name vendor -o -name __pycache__)
  local entry
  while IFS= read -r entry; do
    [[ -n $entry ]] && prune+=(-o -path "./$entry")
  done < <(osw_exclude_paths "${OSW_EXCLUDE_PATHS:-}")
  local start=.
  [[ $wd == . ]] || start="./$wd"
  find "$start" \( "${prune[@]}" \) -prune -o -type f \( -name package.json -o -name pyproject.toml -o -name Pipfile \
    -o -name Gemfile -o -name composer.json -o -name build.gradle -o -name build.gradle.kts -o -name pom.xml \
    -o -name Cargo.toml -o -name '*.csproj' \) -print | sed 's|^\./||' | LC_ALL=C sort
}

toml() { yq -p toml -o json '.' "$1" 2>/dev/null || echo '{}'; }

# declares <manifest>: true when the manifest declares dependencies.
declares() {
  local file=$1
  case $(basename "$file") in
    package.json)
      jq -e '[.dependencies, .devDependencies, .optionalDependencies, .peerDependencies] | map(. // {} | length) | add > 0' "$file" >/dev/null 2>&1
      ;;
    pyproject.toml)
      toml "$file" | jq -e '
        ((.project.dependencies // []) | length) > 0
        or ((.project["optional-dependencies"] // {}) | to_entries | map(.value | length) | add // 0) > 0
        or ((.["dependency-groups"] // {}) | to_entries | map(.value | length) | add // 0) > 0
        or ((.tool.poetry.dependencies // {}) | keys | map(select(. != "python")) | length) > 0' >/dev/null
      ;;
    Pipfile)
      toml "$file" | jq -e '((.packages // {}) | length) + ((.["dev-packages"] // {}) | length) > 0' >/dev/null
      ;;
    Gemfile) grep -qE '^[[:space:]]*gem[[:space:]]' "$file" ;;
    composer.json)
      jq -e '[(.require // {}), (.["require-dev"] // {})] | map(keys[]) | map(select(. != "php" and (startswith("ext-") | not))) | length > 0' "$file" >/dev/null 2>&1
      ;;
    *.csproj) grep -q 'PackageReference' "$file" ;;
    *) return 0 ;;
  esac
}

# project_name <manifest>: the project the manifest itself names, if any.
project_name() {
  local file=$1
  case $(basename "$file") in
    package.json | composer.json) jq -r '.name // empty' "$file" 2>/dev/null ;;
    pyproject.toml) toml "$file" | jq -r '.project.name // .tool.poetry.name // empty' ;;
    Cargo.toml) toml "$file" | jq -r '.package.name // empty' ;;
  esac
}

# find_lockfile <manifest dir> <lockfile names...>: print the nearest directory,
# from the manifest's own up to the repository root, that holds one of them.
find_lockfile() {
  local dir=$1 name
  shift
  while :; do
    for name in "$@"; do
      if [[ $name == 'requirements*.txt' ]]; then
        if compgen -G "$dir/requirements*.txt" >/dev/null; then
          printf '%s\n' "$dir"
          return 0
        fi
      elif [[ -f $dir/$name ]]; then
        printf '%s\n' "$dir"
        return 0
      fi
    done
    [[ $dir == . ]] && return 1
    dir=$(dirname "$dir")
  done
}

# inside_wd <dir>: the directory is the working directory or lies under it.
inside_wd() { [[ $wd == . || $1 == "$wd" || $1 == "$wd"/* ]]; }

# has_lockfile <manifest dir> <lockfile names...>: one sits in the directory or
# an ancestor inside the working directory, where syft reads it.
has_lockfile() {
  local found
  found=$(find_lockfile "$@") && inside_wd "$found"
}

# require_lockfile <manifest> <message> <lockfile names...>: report the message
# when no lockfile covers the manifest, and say where to scan from when the
# nearest one lies above the working directory, because syft would not read it.
require_lockfile() {
  local file=$1 message=$2 found
  shift 2
  if ! found=$(find_lockfile "$(dirname "$file")" "$@"); then
    report "$message"
  elif ! inside_wd "$found"; then
    report "$file is covered only by a lockfile in $found, above working-directory $wd, and syft scans only $wd: set working-directory to $found (the workspace root), or commit a lockfile under $wd."
  fi
}

cmd_lockfiles() {
  local file dir checked=0
  while IFS= read -r file; do
    [[ -n $file ]] || continue
    checked=$((checked + 1))
    dir=$(dirname "$file")
    case $(basename "$file") in
      package.json)
        declares "$file" || continue
        require_lockfile "$file" "$file declares dependencies but has no lockfile in its directory or above: commit one of package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml or bun.lock." \
          package-lock.json npm-shrinkwrap.json yarn.lock pnpm-lock.yaml bun.lock
        ;;
      pyproject.toml)
        declares "$file" || continue
        require_lockfile "$file" "$file declares dependencies but has no lockfile in its directory or above: commit one of uv.lock, poetry.lock, pdm.lock, Pipfile.lock or requirements*.txt." \
          uv.lock poetry.lock pdm.lock Pipfile.lock 'requirements*.txt'
        ;;
      Pipfile)
        declares "$file" || continue
        require_lockfile "$file" "$file declares packages but has no Pipfile.lock in its directory or above." Pipfile.lock
        ;;
      Gemfile)
        declares "$file" || continue
        require_lockfile "$file" "$file declares gems but has no Gemfile.lock in its directory or above." Gemfile.lock
        ;;
      composer.json)
        declares "$file" || continue
        require_lockfile "$file" "$file requires packages but has no composer.lock in its directory or above." composer.lock
        ;;
      build.gradle | build.gradle.kts)
        has_lockfile "$dir" gradle.lockfile ||
          osw_warn "$file has no gradle.lockfile, so transitive Gradle dependencies are not scanned; commit a lockfile (dependency locking) or an SBOM." "Security: SCA"
        ;;
      pom.xml)
        osw_warn "$file: transitive Maven dependencies are not scanned without a build; commit an SBOM or a lockfile to scan them." "Security: SCA"
        ;;
      Cargo.toml)
        has_lockfile "$dir" Cargo.lock || osw_warn "$file has no Cargo.lock, so transitive Rust dependencies are not scanned; commit Cargo.lock." "Security: SCA"
        ;;
      *.csproj)
        if declares "$file"; then
          has_lockfile "$dir" packages.lock.json || osw_warn "$file has no packages.lock.json, so transitive NuGet dependencies are not scanned; turn on RestorePackagesWithLockFile." "Security: SCA"
        fi
        ;;
    esac
  done < <(manifests)
  osw_summary "Lockfile coverage: checked $checked manifest(s) under \`$wd\`."
}

cmd_packages() {
  local packages=${OSW_PACKAGES:?OSW_PACKAGES is required} file names='[]' name any=false count
  while IFS= read -r file; do
    [[ -n $file ]] || continue
    case $(basename "$file") in
      package.json | pyproject.toml | Pipfile | Gemfile | composer.json | *.csproj)
        declares "$file" && any=true
        ;;
    esac
    name=$(project_name "$file")
    [[ -n $name ]] && names=$(jq -c --arg n "$name" '. + [$n]' <<<"$names")
  done < <(manifests)
  [[ $any == true ]] || return 0
  count=$(jq --argjson names "$names" '
    def key: ascii_downcase | gsub("[-_.]+"; "-");
    ($names | map(key)) as $own
    | [.packages[] | select((.name | key) as $k | $own | index($k) | not)] | length' "$packages")
  if [[ $count -eq 0 ]]; then
    report "The SBOM of $wd holds no dependency packages although manifests declare dependencies: syft could not read the lockfiles. Check that they are committed and in a supported format."
  fi
}

case ${OSW_DETECT_MODE:-lockfiles} in
  lockfiles) cmd_lockfiles ;;
  packages) cmd_packages ;;
  *) osw_die "Unknown detect mode ${OSW_DETECT_MODE}." ;;
esac
[[ $problems -eq 0 ]] || exit 1
