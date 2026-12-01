#!/usr/bin/env bash
# Publishes a drafted release and moves the floating major tag (v<major>) to its
# commit with your own git credentials: SSH, or HTTPS with a token that has the
# workflow scope. For a release that is already published it only moves the
# tag, which is also how to roll back. See docs/adr/010-move-the-floating-major-tag-with-the-owners-credentials.md.
#
# Usage: scripts/publish-release.sh <vX.Y.Z>
#
# Reads:  GH_TOKEN or the gh login, the git remote origin, .project-version at
#         the release commit.
# Writes: the published release and the v<major> tag on origin.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
tag=${1:-}
if [[ ! $tag =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
  echo "error: '$tag' is not a release tag; use vX.Y.Z, for example v1.0.4" >&2
  exit 1
fi
major=${BASH_REMATCH[1]}

release=$(gh release view "$tag" --json tagName,isDraft,targetCommitish) || {
  echo "error: there is no release $tag; drafts are made by draft-release.yml on every merge to main" >&2
  exit 1
}
draft=$(jq -r '.isDraft' <<<"$release")
if [[ $draft == true ]]; then
  commit=$(jq -r '.targetCommitish' <<<"$release")
else
  git -C "$repo_root" fetch --quiet --force origin "refs/tags/$tag:refs/tags/$tag"
  commit=$(git -C "$repo_root" rev-parse "$tag^{commit}")
fi
git -C "$repo_root" cat-file -e "$commit^{commit}" 2>/dev/null || git -C "$repo_root" fetch --quiet origin "$commit"

project_major=$(git -C "$repo_root" show "$commit:.project-version" | tr -d '[:space:]')
if [[ $project_major != "$major" ]]; then
  echo "error: $tag is a v$major release, but .project-version at ${commit:0:7} holds $project_major" >&2
  exit 1
fi

if [[ $draft == true ]]; then
  gh release edit "$tag" --draft=false >/dev/null
  echo "Published $tag at ${commit:0:7}"
else
  echo "$tag is already published; moving v$major only"
fi

if ! output=$(git -C "$repo_root" push --force origin "$commit:refs/tags/v$major" 2>&1); then
  echo "$output" >&2
  echo "error: the push of v$major was refused. Moving a tag between commits whose workflow files differ needs your own credential: SSH access, or an HTTPS token with the workflow scope." >&2
  exit 1
fi
echo "Moved v$major to ${commit:0:7}"
