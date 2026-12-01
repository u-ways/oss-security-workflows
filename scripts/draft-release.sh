#!/usr/bin/env bash
# Drafts the next release on every push to main: the patch after the highest
# v<major>.<minor>.<patch> tag (major from .project-version), or v<major>.0.0
# when there is none. Any draft for that version is replaced by a new draft
# targeting the pushed commit, with generated notes. Published releases are
# never deleted.
#
# Usage: scripts/draft-release.sh [commit]   (default: HEAD)
#
# Reads:  GH_TOKEN (gh), the git remote origin and its tags, .project-version.
# Writes: one draft release; prints its tag.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
commit=$(git -C "$repo_root" rev-parse "${1:-HEAD}")
major=$(git -C "$repo_root" show "$commit:.project-version" | tr -d '[:space:]')
[[ $major =~ ^[0-9]+$ ]] || {
  echo "error: .project-version must hold the major version number, got '$major'" >&2
  exit 1
}

latest=$(git -C "$repo_root" ls-remote --tags --refs origin "v$major.*" | sed -E 's|.*refs/tags/||' |
  grep -E "^v$major\.[0-9]+\.[0-9]+$" | LC_ALL=C sort -t. -k2,2n -k3,3n | tail -n1 || true)
if [[ -z $latest ]]; then
  next="v$major.0.0"
else
  IFS=. read -r _ minor patch <<<"${latest#v}"
  next="v$major.$minor.$((patch + 1))"
fi

# Drafts for the next version only; a published release is never touched.
while IFS= read -r draft; do
  [[ -n $draft ]] || continue
  gh release delete "$next" --yes >/dev/null
  echo "Deleted the old draft $draft"
done < <(gh release list --limit 100 --json tagName,isDraft --jq ".[] | select(.isDraft and .tagName == \"$next\") | .tagName")

gh release create "$next" --draft --target "$commit" --title "$next" --generate-notes >/dev/null
echo "Drafted $next at ${commit:0:7}"
