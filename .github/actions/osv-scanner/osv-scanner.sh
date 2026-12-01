#!/usr/bin/env bash
# Checks the exact package versions in the lockfiles under the working
# directory against OSV with the pinned OSV-Scanner. It resolves nothing and
# builds nothing: --no-resolve stops transitive resolution of manifests (no
# deps.dev calls, no guessed versions) and --no-call-analysis=all stops the Go
# and Rust call analysis, which loads packages and can run build scripts.
# OSV-Scanner gets an empty configuration file from outside the workspace, so
# an osv-scanner.toml in the repository cannot ignore findings with no expiry;
# the document notes name any such file.
#
# Exact command (sample tests/samples/osv-scanner/planted.native.json, from the
# repository root):
#   osv-scanner scan source --recursive --no-resolve --no-call-analysis=all --config <empty file> \
#     --format json --output-file <file> --verbosity warn tests/fixtures/osv-scanner/planted
#
# Exit codes: 0 no findings, 1 findings (the gate decides), 128 no lockfiles
# (a warning; the job passes), anything else a scanner error.
#
# Reads:  OSW_WORKING_DIRECTORY, RUNNER_TEMP, GITHUB_WORKSPACE (default: the
#         current directory).
# Writes: outputs document and native; $RUNNER_TEMP/osw/osv-scanner/.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/paths.sh
source "$lib/paths.sh"

wd=$(osw_path_normalise "${OSW_WORKING_DIRECTORY:-.}")
dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/osv-scanner"
root=$(cd "${GITHUB_WORKSPACE:-.}" && pwd)
rm -rf "$dir"
mkdir -p "$dir"
[[ -d $wd ]] || osw_die "working-directory $wd does not exist in the repository." "Security: working-directory"

config="$dir/empty.toml"
: >"$config"

notes='[]'
note() {
  osw_notice "$1"
  notes=$(jq -c --arg n "$1" '. + [$n]' <<<"$notes")
}
while IFS= read -r file; do
  [[ -n $file ]] || continue
  note "OSV-Scanner ignored ${file#./}: its ignore rules would hide findings with no expiry. Exclude findings with osv-scanner-exclusions or sca-exclusions instead."
done < <(find "$wd" -name .git -prune -o -name "$OSW_RESERVED_DIR" -prune -o -type f -name osv-scanner.toml -print | LC_ALL=C sort)

status=0
osv-scanner scan source --recursive --no-resolve --no-call-analysis=all --config "$config" \
  --format json --output-file "$dir/native.json" --verbosity warn "$wd" 2>"$dir/osv-scanner.log" || status=$?
case $status in
  0 | 1) ;;
  128)
    osw_warn "OSV-Scanner found no lockfiles or manifests it recognises in $wd, so it checked nothing."
    osw_summary "OSV-Scanner found no lockfiles in \`$wd\`."
    notes=$(jq -c --arg n "OSV-Scanner found no lockfiles in $wd." '. + [$n]' <<<"$notes")
    printf '{"results": []}\n' >"$dir/native.json"
    ;;
  *)
    cat "$dir/osv-scanner.log" >&2
    osw_die "OSV-Scanner failed with exit code $status. This is a scanner error, not a finding."
    ;;
esac
[[ -s $dir/native.json ]] || osw_die "OSV-Scanner wrote no report."

version=$(osv-scanner --version 2>/dev/null | sed -nE 's/^osv-scanner version: v?([^ ]+).*/\1/p' | head -n1)
jq -L "$lib" --arg root "$root" --arg ref "$wd" --arg version "${version:-unknown}" \
  -f "$script_dir/normalise.jq" "$dir/native.json" | jq --argjson notes "$notes" '.notes += $notes' >"$dir/document.json"
osw_output document "$dir/document.json"
osw_output native "$dir/native.json"
