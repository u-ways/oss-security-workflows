# ADR 010: Move the floating major tag with the owner's credentials

| Status | Date | Deciders |
|---|---|---|
| Accepted | 2026-12-01 | u-ways |

## Problem Statement

Callers pin `security.yml` by commit SHA, but many also want a floating major
tag such as `v1`. Publishing a release must move `v1` to the release commit.
Public projects report that GitHub refuses a GitHub App token, which the job
token is, ref updates whose targets differ under `.github/workflows/`, and
`permissions:` has no `workflows` scope. GitHub does not document this.

## Decision

The owner publishes with `just publish-release <tag>` from a workstation. The
recipe refuses a tag that is not `vX.Y.Z` or whose major differs from
`.project-version` at the release commit, publishes the draft, then
force-pushes `v<major>` with the owner's own git credentials (SSH, or HTTPS
with a token that has the `workflow` scope). For an already published release
it only re-points the tag, which is also the rollback path. `publish-release.yml`
runs on `release: published` with `contents: read` and fails, naming
`just publish-release <tag>`, when `v<major>` does not reach the release commit
within 10 minutes.

Evidence (spike S4, run
[46565611661](https://github.com/u-ways/oss-security-workflows/actions/runs/46565611661),
two throwaway pre-releases, since deleted): with `contents: write`, the job
token moved throwaway tags in all four cases.

| Old to new target | `git push --force` | `PATCH /git/refs/tags/<tag>` |
|---|---|---|
| Commits differ under `.github/workflows/` | accepted | accepted |
| Commits differ only outside `.github/workflows/` | accepted | accepted |

The refusal did not happen for tags moved between commits already on the
remote. The recipe stays: the behaviour is undocumented and a later GitHub
change could revoke it, and publishing a release is a human decision anyway.
Because a job token can move tags, the `Managed: Floating major tags` ruleset
(`.github/rulesets/floating-tags.json`) blocks creating, updating and deleting
`v<major>` tags for everyone but repository administrators, so no workflow
with `contents: write` can point `v1` at other code.

## Reasons

| Alternative | Why not chosen |
|---|---|
| Move the tag in `publish-release.yml` with the job token | Worked in S4, but relies on undocumented behaviour that public projects saw fail; a red release run would then leave `v1` behind silently. |
| A fine-grained token or GitHub App with Contents and Workflows write in a protected environment | Hands-off, but keeps a long-lived credential that can rewrite the workflow every caller runs. Revisit if releases must be unattended. |

## Consequences

- A release needs the owner at a keyboard; `publish-release.yml` fails loudly
  when the tag was not moved, so a release published from the web UI is caught.
- No stored credential and no job token can move `v1`: the floating-tags
  ruleset lets only administrators bypass it.
- Rollback is `just publish-release <previous tag>`.

## Related documents

- `docs/RELEASING.md`, `scripts/publish-release.sh`, `scripts/check-release-tags.sh`,
  `.github/rulesets/floating-tags.json`.
