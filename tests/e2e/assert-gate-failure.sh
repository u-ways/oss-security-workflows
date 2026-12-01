#!/usr/bin/env bash
# Checks a gate test: the enforce step on a planted fixture with default gates
# must have failed, with errors naming every expected tool and <scan>-fail-on.
#
# Usage: tests/e2e/assert-gate-failure.sh <scan> <enforce outcome> <errors json>
#
# Reads:  OSW_EXPECTATIONS (default: tests/e2e/expectations.json).
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
scan=${1:?usage: assert-gate-failure.sh <scan> <outcome> <errors json>}
outcome=${2:-}
errors=${3:-'[]'}
expectations=${OSW_EXPECTATIONS:-$repo_root/tests/e2e/expectations.json}

if [[ $outcome != failure ]]; then
  echo "::error title=Gate test::the $scan enforce step's outcome was ${outcome:-<empty>}; the default gate must fail on the planted fixture"
  exit 1
fi
status=0
while IFS= read -r tool; do
  if jq -e --arg tool "$tool" --arg input "$scan-fail-on" 'any(.[]; startswith($tool + ":") and contains($input))' <<<"$errors" >/dev/null; then
    echo "ok: an error names $tool and $scan-fail-on"
  else
    echo "::error title=Gate test::no enforce error names $tool and $scan-fail-on; errors: $errors"
    status=1
  fi
done < <(jq -r --arg s "$scan" '.gates[$s][]' "$expectations")
exit "$status"
