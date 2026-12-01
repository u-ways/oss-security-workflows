# Releasing

Callers pin `security.yml` by commit SHA with the release as a comment
(`security.yml@<sha> # v1.0.4`), and some follow the floating major tag `v1`.
Releases are continuous: every merge to `main` drafts the next patch, and the
owner publishes it.

## Drafts

`draft-release.yml` runs `just draft-release` on every push to `main`. It
computes the next version, the patch after the highest `v<major>.<minor>.<patch>`
tag with `<major>` from `.project-version` (or `v<major>.0.0` when there is
none), replaces any draft for that version with a new one targeting the pushed
commit, and generates the notes from the merged pull requests, grouped by
`.github/release.yml`: "⬆️ Dependency updates" (label `dependencies`) before
"🔧 Changed". It never deletes a published release.

## Publish

From a workstation, with your own git credentials:

```bash
just publish-release v1.0.4
```

The recipe refuses a tag that is not `vX.Y.Z` or whose major differs from
`.project-version` at the release commit, publishes the draft, then
force-pushes `v1` to the release commit. It needs a credential that can move a
tag whose commits differ in workflow files: SSH access, or an HTTPS token with
the `workflow` scope. When the push is refused it prints GitHub's message and
says which credential is missing. Why it is a manual step, and why the job
token is not used, is recorded in
[ADR 010](adr/010-move-the-floating-major-tag-with-the-owners-credentials.md).

`publish-release.yml` runs on `release: published` with `contents: read` and
runs `just check-release-tags <tag>`, which waits up to 10 minutes for `v1` to
reach the release commit. A release published from the web UI therefore leaves
a red run that names `just publish-release <tag>`.

The `Managed: Release tags` ruleset blocks updating and deleting `vX.Y.Z` tags.
The `Managed: Floating major tags` ruleset blocks creating, moving and deleting
`v<major>` tags for everyone but repository administrators, who bypass it: a
job token with `contents: write` could otherwise move `v1` (spike S4), so only
the owner moves it, with `just publish-release`.

## After publishing

1. Run `just pin-docs` in a docs pull request: it pins every `security.yml@…`
   in the README and `docs/` to the new release's commit with `# vX.Y.Z` and
   removes the pre-release note.
2. Tell the platform repositories the new SHA to pin, or let Renovate propose it.

## Minor and major versions

- A new input, output or scanner that keeps every existing caller working is a
  minor change: push a `vX.(Y+1).0` tag's draft by editing the draft's tag in
  the GitHub UI before `just publish-release`, or publish a patch; callers pin
  by SHA either way.
- Removing or renaming an input, output or artifact name breaks callers. Raise
  `.project-version` to the next major in the same pull request; the next draft
  is then `v<major>.0.0`, and `just publish-release` moves the new `v<major>` tag.

## Roll back

Callers pin SHAs, so a bad release affects only callers who moved to it. Revert
on `main` and publish the next patch, or point `v1` back at the previous release
with `just publish-release <previous tag>`, which only moves the tag for a
published release.

## Pin updates from Renovate

Renovate proposes new tool versions in `versions.json` and new action digests,
each at least 7 days after its release. It cannot compute release asset digests,
so the `Versions` job fails on a tool update until someone checks out the pull
request, runs `just pin-versions`, and pushes the new digests.

Image pins are digests. Upstream rebuilds version tags such as ZAP's `2.17.0`,
so `just verify-versions` requires only that the pinned digest still resolves
and that its image is at least 7 days old. When the tag names a newer digest,
`Versions` passes with a warning that names it; run `just pin-versions` once
that image is 7 days old, or take Renovate's digest update.
