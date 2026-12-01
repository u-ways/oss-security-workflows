#!/usr/bin/env bash
# Checks a gate test: the enforce step on a planted fixture with default gates
# must have failed, with errors naming every expected tool and <scan>-fail-on.
#
# When RUNNER_TEMP is set (in the gate-tests job), it also checks that each
# tool's reports were written before the gate failed: the findings document,
# and the SARIF for every tool that produces one.
#
# Usage: tests/e2e/assert-gate-failure.sh <scan> <enforce outcome> <errors json>
#
# Reads:  OSW_EXPECTATIONS (default: tests/e2e/expectations.json), RUNNER_TEMP.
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
  if [[ -n ${RUNNER_TEMP:-} ]]; then
    base="$tool.scan.gate-$scan"
    exts=(json)
    case $tool in grant | scorecard | zap) ;; *) exts+=(sarif) ;; esac
    for ext in "${exts[@]}"; do
      if [[ -s $RUNNER_TEMP/osw/report/$base/$base.$ext ]]; then
        echo "ok: $base.$ext was written"
      else
        echo "::error title=Gate test::$base.$ext was not written before the gate failed"
        status=1
      fi
    done
  fi
done < <(jq -r --arg s "$scan" '.gates[$s][]' "$expectations")
exit "$status"
