# Architecture decision records

Each ADR records one decision, why it was made and what it costs. See
[AGENTS.md](AGENTS.md) for how to write one.

| ADR | Title | Status |
|---|---|---|
| [000](000-provide-one-reusable-security-workflow.md) | Provide one reusable security workflow for every repository | Accepted |
| [001](001-compose-actions-from-the-workflows-own-commit.md) | Compose actions from the workflow's own commit | Accepted |
| [002](002-run-scanners-as-pinned-checksum-verified-binaries.md) | Run scanners as pinned, checksum-verified binaries | Accepted |
| [003](003-expose-one-required-result-check.md) | Expose one required Result check and skip scans in the merge queue | Accepted |
| [004](004-gate-on-normalised-findings-with-time-boxed-exclusions.md) | Gate on normalised findings with time-boxed exclusions | Accepted |
| [005](005-grant-least-privilege-per-job.md) | Grant least privilege per job | Accepted |
| [006](006-ship-our-own-mit-licensed-opengrep-rules.md) | Ship our own MIT-licensed Opengrep rules | Accepted |
| [007](007-write-action-logic-in-bash-tested-with-bats.md) | Write action logic in bash and jq, tested with bats | Accepted |
| [008](008-scan-one-image-per-call.md) | Scan one image per call, from a registry or a same-run tar | Accepted |
| [009](009-scan-lockfiles-only-and-never-run-repository-code.md) | Scan lockfiles only and never run repository code | Accepted |
| [010](010-move-the-floating-major-tag-with-the-owners-credentials.md) | Move the floating major tag with the owner's credentials | Accepted |
| [011](011-run-codeql-from-the-pinned-cli-bundle.md) | Run CodeQL from the pinned CLI bundle | Accepted |
| [012](012-run-the-image-under-test-only-on-an-internal-network-for-zap.md) | Run the image under test only on an internal network for ZAP | Accepted |
| [013](013-attest-sboms-only-when-asked-and-outside-pull-requests.md) | Attest SBOMs only when asked and outside pull requests | Accepted |
