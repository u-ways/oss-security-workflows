#!/usr/bin/env bash
# Pins every `u-ways/oss-security-workflows/.github/workflows/security.yml@<ref>`
# in README.md and docs/ to the latest published release's commit SHA with the
# release as a comment (`@<sha> # vX.Y.Z`), and removes the README's
# pre-release note. Run it in a docs pull request after publishing a release.
#
# Reads:  GH_TOKEN or the gh login, OSW_REPOSITORY (default:
#         u-ways/oss-security-workflows), OSW_DOCS_ROOT (default: the repository).
# Writes: README.md and docs/**/*.md in place.
set -euo pipefail

root=${OSW_DOCS_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}
repo=${OSW_REPOSITORY:-u-ways/oss-security-workflows}

tag=$(gh release view --repo "$repo" --json tagName --jq .tagName)
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo "error: the latest release '$tag' is not vX.Y.Z" >&2
  exit 1
}
sha=$(gh api "repos/$repo/commits/$tag" --jq .sha)
[[ $sha =~ ^[0-9a-f]{40}$ ]] || {
  echo "error: could not resolve $tag to a commit" >&2
  exit 1
}

mapfile -t files < <(find "$root/README.md" "$root/docs" -name '*.md' -type f 2>/dev/null | LC_ALL=C sort)
for file in "${files[@]}"; do
  sed -i -E "s#(u-ways/oss-security-workflows/\.github/workflows/security\.yml)@[^[:space:]]+( \# [^[:space:]]+)?#\1@$sha \# $tag#g" "$file"
done
sed -i '/<!-- unreleased:start -->/,/<!-- unreleased:end -->/d' "$root/README.md"
echo "Pinned security.yml to $tag ($sha) in ${#files[@]} file(s)."
