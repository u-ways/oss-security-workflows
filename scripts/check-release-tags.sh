#!/usr/bin/env bash
# Checks that the floating major tag reached a published release's commit:
# polls the remote for up to OSW_TAG_WAIT seconds (default 600) and fails, naming
# `just publish-release <tag>`, when v<major> does not point at the release.
#
# Usage: scripts/check-release-tags.sh <vX.Y.Z>
#
# Reads:  OSW_TAG_WAIT, OSW_TAG_INTERVAL (default 15), the git remote origin.
set -euo pipefail

tag=${1:-}
if [[ ! $tag =~ ^v([0-9]+)\.[0-9]+\.[0-9]+$ ]]; then
  echo "::error title=Release::'$tag' is not a release tag (vX.Y.Z)"
  exit 1
fi
major="v${BASH_REMATCH[1]}"
wait=${OSW_TAG_WAIT:-600}
interval=${OSW_TAG_INTERVAL:-15}

# peeled <ref>: the commit a remote tag points at.
peeled() {
  git ls-remote origin "refs/tags/$1" "refs/tags/$1^{}" | awk '{print $1}' | tail -n1
}

deadline=$((SECONDS + wait))
while :; do
  release=$(peeled "$tag")
  floating=$(peeled "$major")
  if [[ -n $release && $release == "$floating" ]]; then
    echo "$major points at $tag (${release:0:7})."
    exit 0
  fi
  if ((SECONDS >= deadline)); then
    echo "::error title=Release::$major does not point at $tag (${release:0:7}); it points at ${floating:0:7}. Run just publish-release $tag from a machine with your own credentials."
    exit 1
  fi
  sleep "$interval"
done
