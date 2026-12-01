# Default SAST rules

`security.yml` runs Opengrep with rules written in this repository, under
`.github/actions/opengrep/rules/<language>/<rule-id>.yaml`, released under the
repository's MIT licence. Callers add their own with `sast-rules`.

## The licence rule

Never copy a rule from a rule set whose licence is not open source. The Semgrep
registry rules use the Semgrep Rules License, and the archived Opengrep rules
fork (`opengrep/opengrep-rules`) uses LGPL-2.1 with the Commons Clause; neither
may be the source of a default rule, in whole or in part. Write each rule from
the language's own documentation and your own test cases. See
[ADR 006](adr/006-ship-our-own-mit-licensed-opengrep-rules.md).

## The rules

| Language | Rule IDs (severity) |
|---|---|
| Python | `python-subprocess-shell-true` (HIGH), `python-os-system-dynamic` (HIGH), `python-eval-exec-dynamic` (HIGH), `python-pickle-load` (HIGH), `python-yaml-unsafe-load` (HIGH), `python-sql-string-format` (HIGH), `python-jwt-verify-disabled` (HIGH), `python-requests-verify-false` (MEDIUM), `python-weak-hash` (MEDIUM), `python-cors-wildcard-credentials` (MEDIUM), `python-tempfile-mktemp` (LOW) |
| JavaScript and TypeScript | `js-child-process-exec-dynamic` (HIGH), `js-eval-dynamic` (HIGH), `js-jwt-none-algorithm` (HIGH), `js-tls-reject-unauthorized-false` (MEDIUM), `js-dom-html-sink` (MEDIUM), `js-weak-hash` (MEDIUM) |
| Go | `go-exec-shell-dynamic` (HIGH), `go-sql-string-format` (HIGH), `go-tls-insecure-skip-verify` (MEDIUM), `go-weak-hash` (MEDIUM) |
| Shell | `bash-curl-pipe-shell` (HIGH), `bash-eval-dynamic` (MEDIUM) |

## Add a rule

1. Write `.github/actions/opengrep/rules/<language>/<rule-id>.yaml`. The file
   name is the rule ID; IDs are global, because Opengrep runs with
   `--no-rewrite-rule-ids`, so prefix them with the language.
2. Give it this metadata:

   ```yaml
   metadata:
     license: MIT
     source: https://github.com/u-ways/oss-security-workflows
     cwe:
       - "CWE-78: Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')"
     security-severity: "8.0"
     category: security
     references:
       - https://docs.python.org/3/library/subprocess.html
   ```

   `security-severity` is the score string GitHub Code Scanning reads, and it
   sets the finding's severity: `8.0` for HIGH (rule `severity: ERROR`), `5.5`
   for MEDIUM (`WARNING`) and `3.0` for LOW (`INFO`).
3. Write its test target, `tests/sast-rules/<language>/<rule-id>.<ext>`, with at
   least one `# ruleid: <rule-id>` line above code the rule must match and one
   `# ok: <rule-id>` line above code it must not.
4. Run `just test-rules`. It stages each rule beside its target and runs
   `opengrep scan --test --no-rewrite-rule-ids`; a broken rule fails and names
   the rule and the missed or incorrect lines. `just check` runs it too, and
   `tests/unit/sast-rules.bats` checks the metadata.

## Callers' rules

`sast-rules` takes rule files or directories relative to the repository root,
one per line. They run beside the default rules, or instead of them with
`sast-default-rules: false`. Registry IDs (`p/…`, `r/…`, `auto`) and URLs are
rejected, so a scan never depends on rules of unknown licence. A caller rule may
not reuse a default rule's ID, and two caller rules may not share one; the SAST
job fails before scanning and names both files. A caller rule without a
`security-severity` score takes its severity from its level.
