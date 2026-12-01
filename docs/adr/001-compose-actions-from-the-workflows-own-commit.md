# ADR 001: Compose actions from the workflow's own commit

| Status | Date | Deciders |
|---|---|---|
| Accepted | 2026-12-01 | u-ways |

## Problem Statement

`security.yml` is built from composite actions in this repository. In a
reusable workflow, `uses: ./path` resolves against the caller's workspace, not
this repository, and `uses: owner/repo/path@ref` needs a ref per action. A
caller pins `security.yml` by commit SHA and must get the actions from that
same commit, or the pin means little.

## Decision

Every job checks out `job.workflow_repository` at `job.workflow_sha` into the
reserved directory `.oss-security-workflows/` (sparse: `.github/actions` plus
the root files such as `versions.json`), with `persist-credentials: false`,
and runs `uses: ./.oss-security-workflows/.github/actions/<name>`. A step before
the checkout fails if the caller tracks that path in git, and removes an
untracked leftover from an earlier run on a persistent runner.

Evidence (spike S1, branch `spike/add-security-workflow`, `ubuntu-26.04`):

| Run | Caller commit | Called workflow | `job.workflow_sha` | Action said |
|---|---|---|---|---|
| [46565121197](https://github.com/u-ways/oss-security-workflows/actions/runs/46565121197) | A `e125d67` | `./…` | A | A |
| [46565289150](https://github.com/u-ways/oss-security-workflows/actions/runs/46565289150) | B `c59e937` | `./…` | B | B |
| [46565289150](https://github.com/u-ways/oss-security-workflows/actions/runs/46565289150) | B `c59e937` | `u-ways/oss-security-workflows/…@e125d67` | A | A |

`job.workflow_repository` was `u-ways/oss-security-workflows`, and
`job.workflow_ref` named the reusable workflow file. A `permissions: {}` job
checked out this public repository and read the caller's visibility (`public`)
with `gh api`. A cross-repository caller was not part of the spike, because
this build may not push to another repository. The first caller in another
repository (`fastapi-app-template`, at the `v1.0.0` SHA) is the live proof:
its logs must show every job's checkout at the pinned SHA and `Result`
passing, and its run is recorded here. If it fails, the fallback below ships
in a patch release.

## Reasons

| Alternative | Why not chosen |
|---|---|
| Embed scripts into `security.yml` with a generator | A 2,000-line file is hard to review, and actions with `uses:` steps cannot be embedded. |
| `uses: u-ways/oss-security-workflows/.github/actions/x@main` | The caller's pin no longer covers the actions. Kept as the fallback below. |
| Check out at `github.workflow_sha` | That is the caller's top-level workflow, not this one. |
| Read `job_workflow_sha` from an OIDC token | Needs `id-token: write` on every caller. |
| GitHub's `uses: $/…` self-repository syntax (July 2026) | Also resolved at the pinned commit in S1, with no checkout. Rejected for v1: the pinned actionlint 1.7.12 rejects it, and it needs runner 2.336.0 or later. Revisit when actionlint supports it. |

Fallback, not needed after S1: replace each local `uses:` with
`u-ways/oss-security-workflows/.github/actions/<name>@main`, exempt that
prefix from the SHA-pin check in `static-workflows.bats`, and set the zizmor
`unpinned-uses` policy `u-ways/oss-security-workflows/*: ref-pin` with the
reason. A caller's SHA pin would then cover `security.yml` only.

## Consequences

- A caller's SHA pin covers every action and every tool pin in
  `versions.json`, because both come from the same commit.
- Each job spends a second or two on the sparse checkout.
- `.oss-security-workflows/` is reserved in callers' workspaces; scanners and
  reporting exclude it.
- The `job.workflow_*` contexts are not available on GitHub Enterprise Server,
  which v1 does not support.

## Related documents

- GitHub `job` context: https://docs.github.com/en/actions/reference/workflows-and-actions/contexts#job-context
- Self-repository syntax: https://github.blog/changelog/2026-07-30-reference-same-repository-actions-with-self-repository-syntax/
- `.github/zizmor.yml` (the `self-repository` audit is turned off with the reason).
