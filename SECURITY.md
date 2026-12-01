# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[private vulnerability reporting](https://github.com/u-ways/oss-security-workflows/security/advisories/new)
for this repository. Do not open a public issue, pull request or discussion for a
suspected vulnerability.

Include what you found, how to reproduce it, which commit or release of
`security.yml` you used and what impact you expect. We aim to acknowledge a report
within five working days and to agree a disclosure date with you once a fix is
ready.

See GitHub's guide to
[privately reporting a security vulnerability](https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability)
for how the form works.

## Supported versions

Only the latest `v1.x.y` release receives fixes. Callers pin `security.yml` by
commit SHA, so a fix reaches you when you move your pin to the release that
carries it.

## Scope

In scope: the reusable workflow, the composite actions under `.github/actions/`,
the scripts under `scripts/` and the pins in `versions.json`.

Out of scope: vulnerabilities in the scanners themselves (report those to their
projects), and findings in the planted test fixtures under `tests/fixtures/`,
which are vulnerable on purpose.
