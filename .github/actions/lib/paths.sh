# shellcheck shell=bash
# Path inputs: validation, exclude-paths parsing, prefix matching and the
# translation of repository-relative entries into each scanner's path base.
# Every path input is relative to the repository root, never to
# working-directory. Source it; it defines functions only and reads no variables.

OSW_RESERVED_DIR=.oss-security-workflows

# osw_path_problem <value>: prints why a path input is invalid, or nothing.
osw_path_problem() {
  local value=$1
  if [[ -z $value ]]; then
    printf 'is empty'
  elif [[ $value == /* ]]; then
    printf 'must be relative to the repository root, without a leading /'
  elif [[ ! $value =~ ^[A-Za-z0-9._/@+-]+$ ]]; then
    printf 'may only hold letters, digits and . _ / @ + - (no spaces or glob characters)'
  elif [[ /$value/ == */../* ]]; then
    printf 'must not contain .. segments'
  fi
}

# osw_path_normalise <value>: drops a leading ./ and trailing slashes; "." stays.
osw_path_normalise() {
  local value=$1
  while [[ $value == ./* ]]; do value=${value#./}; done
  while [[ $value == */ && $value != / ]]; do value=${value%/}; done
  [[ -n $value ]] || value=.
  printf '%s' "$value"
}

# osw_split_paths <raw>: one entry per line, split on new lines and commas,
# trimmed, empty entries dropped.
osw_split_paths() {
  local raw=$1 entry
  raw=${raw//$'\r'/}
  while IFS= read -r entry; do
    entry=$(osw_trim "$entry")
    [[ -n $entry ]] && printf '%s\n' "$entry"
  done < <(tr ',' '\n' <<<"$raw")
  return 0
}

# osw_exclude_paths <raw>: the normalised exclude-paths list, one per line,
# without duplicates and always ending with the reserved directory.
osw_exclude_paths() {
  local entry
  declare -A seen=()
  while IFS= read -r entry; do
    entry=$(osw_path_normalise "$entry")
    if [[ -z ${seen[$entry]:-} && $entry != "$OSW_RESERVED_DIR" ]]; then
      seen[$entry]=1
      printf '%s\n' "$entry"
    fi
  done < <(osw_split_paths "$1")
  printf '%s\n' "$OSW_RESERVED_DIR"
}

# osw_path_under <path> <prefix>: true when path is the prefix or lies under it.
osw_path_under() {
  local path prefix
  path=$(osw_path_normalise "$1")
  prefix=$(osw_path_normalise "$2")
  [[ $prefix == . || $path == "$prefix" || $path == "$prefix"/* ]]
}

# osw_relative_to <dir> <path>: path relative to dir (both repository-relative),
# or nothing when path lies outside dir.
osw_relative_to() {
  local dir path
  dir=$(osw_path_normalise "$1")
  path=$(osw_path_normalise "$2")
  if [[ $dir == . ]]; then
    printf '%s' "$path"
  elif [[ $path == "$dir" ]]; then
    printf '.'
  elif [[ $path == "$dir"/* ]]; then
    printf '%s' "${path#"$dir"/}"
  fi
}

# osw_syft_excludes <working-directory> <exclude-paths list>: syft --exclude
# globs, relative to syft's scan root (the working directory). Entries outside
# the working directory are dropped. The list always holds the reserved
# directory, which can only lie inside the scan root when that is the root.
osw_syft_excludes() {
  local wd=$1 list=$2 entry relative
  while IFS= read -r entry; do
    [[ -n $entry ]] || continue
    relative=$(osw_relative_to "$wd" "$entry")
    [[ -n $relative ]] || continue
    if [[ $relative == . ]]; then printf './**\n'; else printf './%s/**\n' "$relative"; fi
  done <<<"$list"
  return 0
}

# osw_opengrep_excludes <exclude-paths list>: --exclude flags anchored at the
# project root (Opengrep anchors patterns that contain a slash).
osw_opengrep_excludes() {
  local entry
  while IFS= read -r entry; do
    [[ -n $entry ]] && printf -- '--exclude=/%s\n' "$entry"
  done <<<"$1"
  return 0
}
