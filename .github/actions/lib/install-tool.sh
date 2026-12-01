#!/usr/bin/env bash
# Installs one tool pinned in versions.json after verifying its SHA-256 digest.
#
# Usage: install-tool.sh <name> <bin-dir>
#
# Reads:  OSW_VERSIONS_FILE (default: versions.json at the repository root),
#         OSW_REUSE_INSTALLED ("1" skips a tool whose stamp matches its pin; local use only),
#         RUNNER_TEMP or TMPDIR (download directory), GITHUB_PATH (optional).
# Writes: <bin-dir>/<binary> (and <bin-dir>/../opt/<name> for tree installs),
#         <bin-dir>/.<name>.sha256 (the pin it was installed from),
#         <bin-dir> appended to GITHUB_PATH when set.
#
# Nothing is restored from a cache: every install downloads the pinned release
# asset over HTTPS and refuses to run it unless its digest matches the pin.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/common.sh
source "$script_dir/common.sh"

if [[ $# -ne 2 ]]; then
  osw_die "usage: install-tool.sh <name> <bin-dir>"
fi
name=$1
bin_dir=$2
versions_file=${OSW_VERSIONS_FILE:-$script_dir/../../../versions.json}

os=$(uname -s)
arch=$(uname -m)
if [[ $os != Linux || $arch != x86_64 ]]; then
  osw_die "Only Linux x86-64 runners are supported in v1; this runner is $os $arch."
fi

[[ -f $versions_file ]] || osw_die "The versions file $versions_file does not exist."
if ! entry=$(jq -ce --arg n "$name" '.tools[$n] // empty' "$versions_file"); then
  osw_die "versions.json has no tool named $name."
fi

field() { jq -r --arg k "$1" '.[$k] // empty' <<<"$entry"; }
version=$(field version)
expand() { printf '%s' "${1//\{version\}/$version}"; }
repository=$(field repository)
tag=$(expand "$(field tag)")
[[ -n $tag ]] || tag="v$version"
asset=$(expand "$(field asset)")
url=$(expand "$(field url)")
sha256=$(field sha256)
binary=$(field binary)
archive_path=$(expand "$(field archive-path)")
install_mode=$(field install)
mapfile -t version_command < <(jq -r '.["version-command"][]' <<<"$entry")

[[ -n $version && -n $sha256 && -n $binary ]] || osw_die "versions.json entry $name needs version, sha256 and binary."
if [[ -z $url ]]; then
  [[ -n $repository && -n $asset ]] || osw_die "versions.json entry $name needs either url, or repository and asset."
  url="https://github.com/$repository/releases/download/$tag/$asset"
fi
[[ $url == https://* ]] || osw_die "versions.json entry $name must download over https."

mkdir -p "$bin_dir"
bin_dir=$(cd "$bin_dir" && pwd)
stamp="$bin_dir/.$name.sha256"

if [[ ${OSW_REUSE_INSTALLED:-} == 1 && -x $bin_dir/$binary && -f $stamp && $(<"$stamp") == "$sha256" ]]; then
  echo "$name $version is already installed in $bin_dir"
  exit 0
fi

work_dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/downloads/$name-$version"
rm -rf "$work_dir"
mkdir -p "$work_dir/extract"
file="$work_dir/${url##*/}"

echo "Downloading $name $version from $url"
curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
  --retry 3 --retry-delay 2 --retry-all-errors --connect-timeout 20 --output "$file" "$url" ||
  osw_die "Could not download $name $version from $url."

actual=$(sha256sum "$file" | cut -d' ' -f1)
if ! printf '%s  %s\n' "$sha256" "$file" | sha256sum --check --status; then
  rm -rf "$work_dir"
  osw_die "SHA-256 mismatch for $name $version (${url##*/}): versions.json pins $sha256 but the download is $actual. $name was not run."
fi

extract="$work_dir/extract"
case $file in
  *.tar.gz | *.tgz) tar -xzf "$file" -C "$extract" ;;
  *.tar.xz) tar -xJf "$file" -C "$extract" ;;
  *.tar.zst) tar --zstd -xf "$file" -C "$extract" ;;
  *.zip) unzip -q "$file" -d "$extract" ;;
  *) cp "$file" "$extract/$binary" ;;
esac

if [[ $install_mode == codeql-bundle ]]; then
  # The CodeQL launcher finds its distribution from its own real path, which a
  # symlink can break, so a two-line wrapper runs it from the extracted tree.
  tree="$(dirname "$bin_dir")/codeql-bundle-$version"
  [[ -x $extract/codeql/codeql ]] || osw_die "The $name archive has no launcher at codeql/codeql."
  rm -rf "$tree"
  mkdir -p "$tree"
  mv "$extract/codeql" "$tree/codeql"
  rm -f "$bin_dir/$binary"
  printf '#!/usr/bin/env bash\nexec "%s/codeql/codeql" "$@"\n' "$tree" >"$bin_dir/$binary"
  chmod 0755 "$bin_dir/$binary"
elif [[ $install_mode == bats-core ]]; then
  # The bats source archive ships its own installer, which keeps bin/, lib/ and libexec/ together.
  source_root="$extract/${archive_path:-bats-core-$version}"
  [[ -x $source_root/install.sh ]] || osw_die "The $name archive has no install.sh at ${archive_path}."
  opt_dir="$(dirname "$bin_dir")/opt/$name"
  rm -rf "$opt_dir"
  "$source_root/install.sh" "$opt_dir" >/dev/null
  ln -sfn "$opt_dir/bin/$binary" "$bin_dir/$binary"
elif [[ -n $install_mode ]]; then
  osw_die "versions.json entry $name has an unknown install mode: $install_mode."
else
  source_file="$extract/${archive_path:-$binary}"
  [[ -f $source_file ]] || osw_die "The $name archive has no file at ${archive_path:-$binary}."
  rm -f "$bin_dir/$binary"
  cp "$source_file" "$bin_dir/$binary"
  chmod 0755 "$bin_dir/$binary"
fi

reported=$("$bin_dir/$binary" "${version_command[@]:1}" 2>&1 | head -n 20) || true
if [[ $reported != *"$version"* ]]; then
  rm -f "$bin_dir/$binary"
  osw_die "$name reports a version other than the pinned $version: ${reported%%$'\n'*}"
fi

printf '%s\n' "$sha256" >"$stamp"
rm -rf "$work_dir"
if [[ -n ${GITHUB_PATH:-} ]]; then
  printf '%s\n' "$bin_dir" >>"$GITHUB_PATH"
fi
echo "Installed $name $version into $bin_dir"
