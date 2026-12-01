# ADR 006: Ship our own MIT-licensed Opengrep rules

| Status | Date | Deciders |
|---|---|---|
| Accepted | 2026-12-01 | u-ways |

## Problem Statement

Opengrep, the open-source fork of Semgrep, ships no rules of its own. The
large rule sets it can run are not open source: the Semgrep registry rules use
the Semgrep Rules License, and the Opengrep rules fork
(`opengrep/opengrep-rules`) is archived and licensed LGPL-2.1 with the Commons
Clause. The MIT rule sets that exist (`elttam/semgrep-rules`,
`0xdea/semgrep-rules`, `dgryski/semgrep-go`) cover C, Java or Go only, not the
Python and JavaScript this platform writes. A public workflow cannot make any
of the first two its default.

## Decision

- Write the default rules in this repository, from scratch, under
  `.github/actions/opengrep/rules/<language>/`, released under the repository's
  MIT licence: 23 rules for Python, JavaScript and TypeScript, Go and shell,
  each with a CWE and a `security-severity` score.
- Test every rule with `just test-rules` on every pull request.
- Run Opengrep with `--no-rewrite-rule-ids`, so finding IDs are the IDs written
  in the rule files, and reject caller rules that reuse an ID.
- Let callers add rule files with `sast-rules`; reject registry IDs and URLs.
- Keep Opengrep's built-in ignore list (it skips `test/`, `tests/`, `build/`,
  `vendor/`, `dist/` and more when the repository root has no `.semgrepignore`):
  it is upstream's documented behaviour. The README, the FAQ and the step
  summary say when it applied and that a root `.semgrepignore`, even an empty
  one, replaces it. This repository commits one so its e2e calls scan the
  fixtures under `tests/`.

## Reasons

| Alternative | Why not chosen |
|---|---|
| The Semgrep registry rules | Not open source (Semgrep Rules License). |
| The archived Opengrep rules fork | LGPL-2.1 with the Commons Clause: not open source, and unmaintained. |
| Vendor the MIT C, Java and Go sets now | They do not cover Python or JavaScript; they can be added later with their licence files. |
| Move the SAST fixtures out of `tests/` | Hides the built-in list from this repository instead of documenting it for callers. |
| Generate an ignore file for `--semgrepignore-filename` | Opengrep reads that name in the project root, so the action would write into the caller's checkout and silently override upstream defaults. |

## Consequences

- The default rules are narrow next to commercial rule sets; the README says
  so, callers add their own, and CodeQL arrives as an option in
  `add-optional-scanners`.
- Every rule change is reviewed with its test in the same pull request.
- Callers whose code lives under `tests/` or `build/` must add a root
  `.semgrepignore` to have it scanned.

## Related documents

- `docs/SAST_RULES.md`: how to add a rule.
- Opengrep 2.0.0 ignore list: https://github.com/opengrep/opengrep/blob/v2.0.0/src/targeting/Semgrepignore.ml
- Opengrep rules fork licence: https://github.com/opengrep/opengrep-rules
