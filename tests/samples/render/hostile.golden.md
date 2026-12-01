<!-- oss-security-workflows:opengrep -->
### SCA: opengrep 2.0.0
Target `tests/fixtures/sca/planted` · commit `0123456` · gate `HIGH` (`sast-fail-on`)

> [!CAUTION]
> 1 finding breaches the gate `HIGH` (`sast-fail-on`). Fix it, or exclude it for a while with `sast-exclusions`.

| Critical | High | Medium | Low | Unknown | Excluded |
|---:|---:|---:|---:|---:|---:|
| 1 | 0 | 0 | 0 | 0 | 0 |

- Opengrep built-in ignore list applied: no .semgrepignore at the repository root.

<details><summary>Findings (1, showing up to 50)</summary>

| Severity | ID | Package or location | Fixed in | Title | Status |
|---|---|---|---|---|---|
| CRITICAL | rule-x | [src/app.py:12](https://github.com/u-ways/example/blob/0123456789abcdef0123456789abcdef01234567/src/app.py#L12) | — | Hostile &lt;img src=x onerror=alert(1)&gt; \| &#96;rm -rf&#96; &amp; more second line, see &#91;docs&#93;(http://evil.example/x) !&#91;p&#93;(http://evil.example/p.png) @&#8203;octocat | **blocking** |

</details>

[Run summary](https://github.com/u-ways/example/actions/runs/1) · oss-security-workflows `fedcba9`
