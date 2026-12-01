# Frequently asked questions

## Does my repository need a set-up hook?

No. Version 1 never runs your repository's code: syft reads the lockfiles
(`uv.lock`, `package-lock.json`, `poetry.lock` and others) directly, so you need
no `setup-env` action, no language toolchain and no build before the scan. A
hook that builds the project would run untrusted code in a job that can write
pull request comments and Code Scanning alerts; see
[ADR 009](adr/009-scan-lockfiles-only-and-never-run-repository-code.md). Commit
a lockfile for every manifest that declares dependencies.

## Which check do I require in my ruleset?

Only `<your job name> / Result`, for example `Security / Result`. It needs every
other job of the workflow and fails when any scan failed, when `Plan` rejected an
input, or when a planned scan did not run.

## Why did Plan fail before any scan ran?

`Plan` validates every input first and reports every problem in one run, each as
an error titled `Security: <input>` that names the input and the accepted form.
Fix the inputs it names and run again.

## Can I call the workflow twice in one workflow run?

Yes, with a different `artifact-slug` for each call, so the report artifacts get
different names. Two calls with the same names fail the second scan job.

## How do I cut the cost on a private repository?

Each scan job is billed for at least a minute. Turn off what you do not need
(`sast: false`, `iac: false`, `workflow-lint: false` and so on), and keep the
merge queue skip on.
