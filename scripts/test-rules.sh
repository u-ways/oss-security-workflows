#!/usr/bin/env bash
# Runs Opengrep's rule tests for every default rule: each rule file is staged
# beside its target (tests/sast-rules/<language>/<rule-id>.<ext>) in a temporary
# directory, then `opengrep scan --test --no-rewrite-rule-ids` checks that every
# `ruleid:` line matches and no `ok:` line does. A rule without a target fails.
#
# Reads:  OSW_RULES_DIR (default: .github/actions/opengrep/rules),
#         OSW_RULE_TARGETS_DIR (default: tests/sast-rules).
# Writes: nothing outside a temporary directory; exits 1 when a test fails.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
rules_dir=${OSW_RULES_DIR:-$repo_root/.github/actions/opengrep/rules}
targets_dir=${OSW_RULE_TARGETS_DIR:-$repo_root/tests/sast-rules}
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT

missing=0 count=0
while IFS= read -r rule; do
  language=$(basename "$(dirname "$rule")")
  id=$(basename "$rule" .yaml)
  mapfile -t targets < <(find "$targets_dir/$language" -maxdepth 1 -type f -name "$id.*" 2>/dev/null)
  if [[ ${#targets[@]} -ne 1 ]]; then
    echo "error: the rule $language/$id needs exactly one test target at tests/sast-rules/$language/$id.<ext>" >&2
    missing=1
    continue
  fi
  mkdir -p "$stage/$id"
  cp "$rule" "$stage/$id/$id.yaml"
  cp "${targets[0]}" "$stage/$id/"
  count=$((count + 1))
done < <(find "$rules_dir" -name '*.yaml' | LC_ALL=C sort)

[[ $missing -eq 0 ]] || exit 1
echo "Testing $count rules."
opengrep scan --test --no-rewrite-rule-ids "$stage"
