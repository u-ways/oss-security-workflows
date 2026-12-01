# Contributing

## Bootstrap

On Linux x86-64, with bash, curl, sha256sum, tar, unzip and jq:

```bash
./scripts/install-tools.sh && .tools/bin/just check
```

`scripts/install-tools.sh` installs every tool pinned in `versions.json`,
`just` included, into `.tools/bin`, verifying each SHA-256 digest; no root is
needed. The `justfile` puts `.tools/bin` first on `PATH`, so afterwards plain
`just` works too. `just` alone lists every recipe.

## Recipes

| Recipe | Does |
|---|---|
| `just check` | Shell lint, workflow lint, unit tests, rule tests, the offline versions check and `openspec validate --all --strict`: what CI runs. |
| `just test-unit [files]` | The bats unit tests. |
| `just update-golden` | Rewrites the golden files from the current normalisers; review the diff. |
| `just test-rules` | The Opengrep rule tests. |
| `just format-shell` | Formats the shell scripts with shfmt. |
| `just check-versions` / `just verify-versions` / `just pin-versions` | `versions.json`: offline check, check against GitHub, fill in digests. |
| `just export-diagrams` | Exports the diagram PNG and its `.sha256` sidecar. |
| `just plan-rulesets` / `just apply-rulesets` | The repository rulesets as code. |

## Diagrams

Edit `docs/diagrams/security-workflow.drawio` in draw.io, then run
`just export-diagrams`. It needs the draw.io desktop app (`drawio`) on `PATH`,
and `xvfb-run` on a machine without a display. It writes the PNG with the
diagram embedded and records the `.drawio` file's SHA-256 beside it; `just check`
only compares that sidecar with the `.drawio`, so it does not need draw.io, but
it fails when the PNG is out of date.

## Tests

- Unit tests (`tests/unit/*.bats`) run every action script offline, with PATH
  stubs for `gh`, `curl`, `docker`, `uname` and the scanners, and golden files
  for every normaliser. Scripts under test run with every `GITHUB_*`,
  `RUNNER_*` and `INPUT_*` variable unset unless the test sets it (`osw_run`).
- Rule tests check every default Opengrep rule against its target in
  `tests/sast-rules/`.
- CI adds action tests, gate tests and end-to-end calls of `security.yml` on
  the planted and clean fixtures; see [E2E_TESTS.md](E2E_TESTS.md).

## Conventions

- Behaviour changes start as an OpenSpec change under `openspec/changes/`.
- Logic lives in `*.sh` and `*.jq` beside each `action.yml`; `action.yml` only
  maps inputs to `env` and calls a script. No `${{` inside a `run:` script.
- Every version and digest lives in `versions.json`; third-party actions are
  pinned by full commit SHA with a `# vX.Y.Z` comment.
- Conventional Commits, signed. Pull requests use the template's What, Why, How
  and Test sections and are squash-merged.
- British English. Decisions go in `docs/adr/` (see `docs/adr/AGENTS.md`).
