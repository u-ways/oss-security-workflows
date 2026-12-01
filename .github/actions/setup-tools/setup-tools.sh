#!/usr/bin/env bash
# Installs the named tools from versions.json, each verified by SHA-256 and
# version with lib/install-tool.sh, into the bin directory.
#
# Reads:  OSW_TOOLS (tool names separated by spaces or new lines), OSW_BIN_DIR
#         (default: $RUNNER_TEMP/osw/bin), OSW_VERSIONS_FILE (install-tool.sh).
# Writes: the tools into the bin directory.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
bin_dir=${OSW_BIN_DIR:-${RUNNER_TEMP:?RUNNER_TEMP is required}/osw/bin}
read -r -d '' -a tools <<<"${OSW_TOOLS:-}" || true
for tool in "${tools[@]}"; do
  "$script_dir/../lib/install-tool.sh" "$tool" "$bin_dir"
done
