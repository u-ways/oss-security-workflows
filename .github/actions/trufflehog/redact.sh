#!/usr/bin/env bash
# Reduces TruffleHog's raw JSON lines to an allow-list, so no secret value
# reaches a log, artifact, comment or Code Scanning, and checks TruffleHog's own
# log before showing it. For each result it keeps only:
#   id        TH- and the first 16 hex characters of the SHA-256 of
#             DetectorName, a newline, and RawV2 (or Raw when RawV2 is empty)
#   rule      ExtraData.name for a custom detector (DetectorName CustomRegex),
#             otherwise DetectorName
#   title     "<rule> secret, verified" or "<rule> secret, unknown"
#   severity  CRITICAL when verified, otherwise HIGH
#   location  the file and line, and the commit in the document notes
# Every other field, current or future (Raw, RawV2, Redacted, ExtraData,
# StructuredData, SecretParts …), is dropped. The raw file and the guard's
# pattern file are mode 0600 and one EXIT trap deletes both. The log guard
# searches the log for every raw value of 8 characters or more, split on new
# lines with empty lines dropped; on a match it withholds the log and fails.
#
# Usage: redact.sh <raw JSON lines> <log> <output dir> <working-directory> <version>
#
# Writes: <dir>/document.json (the findings document before exclusions); the
#         log, or an error that it was withheld.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$script_dir/../lib/common.sh"

raw=${1:?usage: redact.sh <raw> <log> <dir> <working-directory> <version>}
log=${2:?}
dir=${3:?}
ref=${4:-.}
version=${5:-unknown}
umask 077
mkdir -p "$dir"
patterns="$dir/guard.patterns"
trap 'rm -f "$raw" "$patterns"' EXIT

# The guard: never show a log that holds a raw value.
jq -r '.Raw, .RawV2 | select(type == "string" and length >= 8)' "$raw" | grep -v '^$' >"$patterns" || true
if [[ -s $patterns ]] && grep -qF -f "$patterns" "$log"; then
  rm -f "$log"
  osw_die "TruffleHog log may contain a secret; log withheld."
fi
if [[ -s $log ]]; then
  echo "::group::TruffleHog log"
  osw_print_untrusted <"$log"
  echo "::endgroup::"
fi

# Fingerprints, in input order, computed without the value reaching argv.
fingerprints="$dir/fingerprints.txt"
: >"$fingerprints"
while IFS=$'\t' read -r detector value; do
  printf 'TH-%s\n' "$({
    printf '%s\n' "$detector"
    base64 -d <<<"$value"
  } | sha256sum | cut -c1-16)" >>"$fingerprints"
done < <(jq -r '[.DetectorName // "", ((if (.RawV2 // "") != "" then .RawV2 else (.Raw // "") end) | @base64)] | @tsv' "$raw")

jq -s --rawfile fps "$fingerprints" --arg ref "$ref" --arg version "$version" '
  ($fps | split("\n")) as $ids
  | [to_entries[] | .key as $i | .value
      | ((.SourceMetadata.Data.Git // .SourceMetadata.Data.Filesystem // {})) as $where
      | (if .DetectorName == "CustomRegex" and ((.ExtraData.name // "") | type) == "string" and (.ExtraData.name // "") != ""
         then .ExtraData.name else (.DetectorName // "unknown") end) as $rule
      | (if .Verified == true then "verified" else "unknown" end) as $state
      | {
          id: $ids[$i],
          aliases: [],
          rule: $rule,
          severity: (if .Verified == true then "CRITICAL" else "HIGH" end),
          title: "\($rule) secret, \($state)",
          location: {path: ($where.file // "" | ltrimstr("./")), line: ($where.line // null)},
          package: null,
          fixable: true,
          url: null,
          excluded: null,
          commit: ($where.commit // null)
        }] as $all
  | ($all | unique_by(.id, .location.path, .location.line)) as $findings
  | {
      schema: "oss-security-workflows/findings/v1",
      tool: {name: "trufflehog", version: $version},
      scan: "trufflehog",
      slug: "",
      target: {kind: "repository", ref: $ref},
      findings: [$findings[] | del(.commit)],
      notes: [$findings[] | select(.commit != null) | "\(.id) at \(.location.path):\(.location.line) was added in commit \(.commit)."]
    }' "$raw" >"$dir/document.json"
rm -f "$fingerprints"
