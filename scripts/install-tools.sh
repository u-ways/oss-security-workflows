#!/usr/bin/env bash
# Installs every tool pinned in versions.json, just included, into .tools/bin.
# Needs only bash, curl, sha256sum, tar, unzip and jq, so a machine without just
# can bootstrap itself:
#
#   ./scripts/install-tools.sh && .tools/bin/just check
#
# Usage: scripts/install-tools.sh [tool...]   (default: every tool)
#
# Reads:  OSW_VERSIONS_FILE (default: versions.json), OSW_TOOLS_DIR (default: .tools).
# Writes: <tools dir>/bin/<binary> for each tool.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
versions_file=${OSW_VERSIONS_FILE:-$repo_root/versions.json}
tools_dir=${OSW_TOOLS_DIR:-$repo_root/.tools}

for required in bash curl sha256sum tar unzip jq; do
  if ! command -v "$required" >/dev/null 2>&1; then
    echo "error: $required is required to install the tools" >&2
    exit 1
  fi
done

if [[ $# -gt 0 ]]; then
  tools=("$@")
else
  mapfile -t tools < <(jq -r '.tools | keys[]' "$versions_file")
fi

for tool in "${tools[@]}"; do
  OSW_VERSIONS_FILE=$versions_file OSW_REUSE_INSTALLED=1 \
    "$repo_root/.github/actions/lib/install-tool.sh" "$tool" "$tools_dir/bin"
done
echo "Installed ${#tools[@]} tools into $tools_dir/bin"
