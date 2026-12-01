# ADR 007: Write action logic in bash and jq, tested with bats

| Status | Date | Deciders |
|---|---|---|
| Accepted | 2026-12-01 | u-ways |

## Problem Statement

The composite actions validate inputs, normalise a dozen report formats,
apply gates and exclusions, render Markdown and call the GitHub API. That
logic needs a language that runs on every caller's runner without set-up, and
tests that run offline on a laptop and in CI.

## Decision

All logic lives in `*.sh` scripts and `*.jq` filters beside each `action.yml`.
`action.yml` files only map inputs to `env` and call
`"${GITHUB_ACTION_PATH}/<name>.sh"`; scripts never contain `${{`. Scripts use
`set -euo pipefail`, list every variable they read and output they write in a
header, and default `GITHUB_OUTPUT` and `GITHUB_STEP_SUMMARY` so they run
outside Actions. `OSW_TODAY` overrides today's date for tests.

bats-core 1.14.0 runs the unit tests with our own assertion helpers (no
`bats-assert`) and PATH stubs for `gh`, `curl`, `docker`, `uname` and, where a
test needs one, a scanner that records its arguments and environment.
Normalisers are tested against stored native reports and golden files.

## Reasons

| Alternative | Why not chosen |
|---|---|
| TypeScript bundles tested with vitest | Each action needs a committed `dist/` bundle, a rebuild check and a bot that rebuilds Renovate pull requests with signed commits; a second toolchain on every caller run. |
| Python standard-library scripts | Good JSON handling, but a second language beside the bash glue; jq is on every runner and handles every transform needed here. |

## Consequences

- No build step: the code callers run is the code in the commit they pinned.
- bash needs discipline: shellcheck and shfmt run in `just check`, and helpers
  in `.github/actions/lib/` keep escaping and outputs in one place.
- Golden files make normaliser changes visible in review; `just update-golden`
  rewrites them.

## Related documents

- `tests/unit/helpers.bash`, `tests/unit/stubs/`.
- bats-core: https://github.com/bats-core/bats-core
