<!-- oss-security-workflows:grype -->
### SCA: grype 0.122.1
Target `tests/fixtures/sca/planted` · commit `0123456` · report only (`sca-fail-on` is empty)

> [!WARNING]
> 2 active findings, none breaching (report only: `sca-fail-on` is empty).
> Report only: 1 finding would breach the default gate `HIGH|fixed`; set `sca-fail-on` to enforce it.

| Critical | High | Medium | Low | Unknown | Excluded |
|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 0 | 0 | 0 | 1 |

<details><summary>Findings (3, showing up to 50)</summary>

| Severity | ID | Package or location | Fixed in | Title | Status |
|---|---|---|---|---|---|
| CRITICAL | [CVE-2020-1747](https://nvd.nist.gov/vuln/detail/CVE-2020-1747) | pyyaml 5.3 · [`tests/fixtures/sca/planted/requirements.txt`](https://github.com/u-ways/example/blob/0123456789abcdef0123456789abcdef01234567/tests/fixtures/sca/planted/requirements.txt) | 5.3.1 | PyYAML arbitrary code execution through full_load | not blocking |
| HIGH | CVE-2026-0001 | lodash 4.17.15 · [`tests/fixtures/sca/planted/package-lock.json`](https://github.com/u-ways/example/blob/0123456789abcdef0123456789abcdef01234567/tests/fixtures/sca/planted/package-lock.json) | — | A High finding without a fix | not blocking |
| MEDIUM | CVE-2026-0002 | lodash 4.17.15 · [`tests/fixtures/sca/planted/package-lock.json`](https://github.com/u-ways/example/blob/0123456789abcdef0123456789abcdef01234567/tests/fixtures/sca/planted/package-lock.json) | 4.17.21 | Excluded for now | excluded until 2027-01-31 |

</details>

[Run summary](https://github.com/u-ways/example/actions/runs/1) · oss-security-workflows `fedcba9`
