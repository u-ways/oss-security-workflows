#!/usr/bin/env bash
# Exports page 1 of every draw.io diagram under docs/diagrams/ to a PNG beside it,
# with the diagram embedded (-e) so the PNG stays editable, and records the SHA-256 of the
# .drawio file it came from in <name>.drawio.sha256. The documentation tests fail
# when a .drawio changes without a new export.
#
# Needs the draw.io desktop app (drawio) on PATH; on a machine without a display
# it runs under xvfb-run.
#
# Reads:  OSW_DIAGRAMS_DIR (default: docs/diagrams), DISPLAY, WAYLAND_DISPLAY.
# Writes: <name>.drawio.png and <name>.drawio.sha256 for each <name>.drawio.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
dir=${OSW_DIAGRAMS_DIR:-$repo_root/docs/diagrams}

command -v drawio >/dev/null 2>&1 || {
  echo "error: the draw.io desktop app (drawio) is not on PATH; install it to export diagrams" >&2
  exit 127
}
runner=()
if [[ -z ${DISPLAY:-} && -z ${WAYLAND_DISPLAY:-} ]]; then
  command -v xvfb-run >/dev/null 2>&1 || {
    echo "error: no display and no xvfb-run; install xvfb to export headless" >&2
    exit 1
  }
  runner=(xvfb-run --auto-servernum)
fi

profile=$(mktemp -d)
trap 'rm -rf "$profile"' EXIT
shopt -s nullglob
for diagram in "$dir"/*.drawio; do
  # Page 1 as the PNG; -e embeds the whole diagram, every page, so it stays editable.
  "${runner[@]}" drawio --user-data-dir="$profile" -x -f png -e -s 2 -b 10 -p 1 -o "$diagram.png" "$diagram" 2>/dev/null
  sha256sum "$diagram" | cut -d' ' -f1 >"$diagram.sha256"
  echo "Exported $diagram.png"
done
