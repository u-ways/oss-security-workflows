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

## How do I download the SBOM?

The `sbom-artifact` output names the CycloneDX SBOM artifact, and
`image-sbom-artifact` the image's. Each artifact is one unarchived file, so it
needs `actions/download-artifact` v8 or later; older versions cannot read it.

```yaml
      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2
        with:
          name: ${{ needs.security.outputs.sbom-artifact }}
```

## Why does the SCA scan fail on a manifest without a lockfile?

Without a lockfile the scanner cannot know which versions you install, so it
cannot say they are safe. Commit the lockfile, or set
`sca-require-lockfiles: false` to turn the failure into a warning.

In a workspace, scan from the directory that holds the shared lockfile. syft
reads only `working-directory`, so a member such as `packages/api` scanned on
its own, with `uv.lock` at the workspace root, fails with an error that names
the directory to use instead.

## Why does the SBOM list my own project?

syft records the project at the root of each lockfile (the npm root package,
the uv project) as a package. It is not a dependency: the coverage check and the
end-to-end tests ignore it.

## Why is my tests/ directory not scanned by SAST?

When the repository root has no `.semgrepignore`, Opengrep applies its built-in
ignore list, which skips `test/`, `tests/`, `testsuite/`, `build/`, `vendor/`,
`dist/`, `node_modules/`, `.venv/`, `*_test.go` and minified files. Add a root
`.semgrepignore`, even an empty one, to replace the list with your own; list in
it only what you want skipped. The SAST step summary says when the built-in list
applied.

## Can I add my own SAST rules?

Yes: put Opengrep rule files in your repository and list the files or
directories in `sast-rules`, one per line, relative to the repository root. Give
each rule an ID that no default rule uses. Add a `security-severity` score in
its metadata to set its severity; without one, `ERROR` is HIGH, `WARNING` MEDIUM
and `INFO` LOW.

## How do I exclude a secret that is not one?

Prefer removing it. If it must stay (a documented example value, a test key),
add its fingerprint to `secrets-exclusions` with a date, in the working-tree
form `<file>:<rule>:<line>` with the line where the value is now, which also
covers the same finding in the history, even when the commit that added it put
it on another line:
`config/example.env:generic-api-key:3,2027-03-01,documented example value`. The
fingerprints are in `gitleaks.scan.json` and in the step summary. A
`.gitleaksignore` at the repository root works too, but never expires.

## Why does the secrets scan need the whole history?

The secrets job checks out with `fetch-depth: 0` so it can scan the commits a
pull request or push adds, catching a secret that was added and then removed.
With `secrets-history: none` it scans the working tree only.

## Why are most checkov findings MEDIUM?

checkov gives severities only with a vendor account. This workflow ranks a
curated list of high-risk checks as CRITICAL or HIGH (see the README) and the
rest as MEDIUM, so the default `iac-fail-on: HIGH` blocks the dangerous
misconfigurations without failing on every best-practice check. Set
`iac-fail-on: MEDIUM` to enforce them all.

## Which configuration files in my repository do the scanners use?

Only those that keep a trail in the reports: `.gitleaks.toml` and
`.gitleaksignore`, a root `.semgrepignore`, `.github/zizmor.yml`,
`.github/actionlint.yaml`, and inline suppressions (`# nosemgrep`,
`# checkov:skip=`, `# hadolint ignore=`, `# zizmor: ignore[…]`). `.syft.yaml`,
`.grype.yaml` and `.hadolint.yaml` are never loaded, and `.checkov.yaml` and
`.checkov.yml` are deleted from the job's checkout before checkov runs, because
they can load external checks, which would run your repository's code. A
pull request could otherwise hide findings with no expiry. The step notices and
report notes name each file that was ignored; exclude findings with the
time-boxed `*-exclusions` inputs instead.

## How do I skip one IaC check?

For a single resource, use the tool's inline skip: `# checkov:skip=<ID>:<reason>`
or `# hadolint ignore=<rule>`. For a time-boxed exception across the
repository, add `<ID>,YYYY-MM-DD,reason` to `iac-exclusions`.

## Why does workflow lint ignore working-directory?

GitHub runs workflows only from the repository root's `.github/workflows/`, so
that is what the workflow tools lint by default, wherever your code lives.
`workflow-lint-root` changes it, for example to lint a workflow template kept in
a sub-directory.

## How do I accept a zizmor finding on purpose?

Add an inline comment with the reason on the line zizmor points at, for example
`permissions: write-all # zizmor: ignore[excessive-permissions] needed to …`,
or a rule in `.github/zizmor.yml`. Both are versioned with the workflow they
explain.

## Which image ID do I compare before pushing?

`image-id`, after `docker load` of the same tar:
`docker image inspect --format '{{.Id}}' <image>` must equal it. Under the
containerd image store (the Docker 29 default) that ID is the digest of the
image index or manifest, not the config digest, so do not compare
`image-config-digest` with it. Load and compare on the same kind of runner that
built the tar, so both use the same store.

## Can I scan several images in one call?

No: one image per call keeps the outputs and the gate unambiguous. Call the
workflow once per image, each with its own `artifact-slug`.

## Why does Scorecard say Branch-Protection is inconclusive?

The job token cannot always read the repository's rules, and Scorecard then
scores the check -1. The workflow reports it as an UNKNOWN, inconclusive finding,
and no gate counts UNKNOWN findings, so it never fails the job. Map a token that can read the rules as
`SCORECARD_TOKEN` to score it.

## Why is CodeQL skipped on my private repository, or rejected for my language?

The GitHub CodeQL terms allow CI use only on open-source codebases hosted on
GitHub.com, so the `codeql` job runs only on public repositories, and `Plan`
fails it unless GitHub detects an OSI-approved licence. It accepts only
`actions`, `c-cpp`, `javascript-typescript`, `python` and `ruby`: in build mode
`none`, `csharp`, `java-kotlin` and `rust` still run repository build tooling
(dotnet restore, Gradle or Maven, `build.rs`), and `go` and `swift` need a
build, which this workflow never runs. Opengrep still scans those languages.
See [OPTIONAL_SCANNERS.md](OPTIONAL_SCANNERS.md#codeql).

## Why is TruffleHog off by default?

TruffleHog checks each candidate secret by sending it to its issuer's API, or to
the endpoint of a custom detector. That proves a leak is live, but it is a
network call with your data that you should choose to make. It also reads the
same commits as gitleaks rather than the whole working tree, so the same values
are not re-verified on every run. See
[OPTIONAL_SCANNERS.md](OPTIONAL_SCANNERS.md#trufflehog).

## Why does the ZAP API scan need an image and send no credentials?

ZAP tests the running API, so the job runs your image, from `image` or a
`docker save` tar in `image-artifact`, as a container on an internal network
with no route out. An app that validates tokens against an identity provider
cannot reach it there, and ZAP's reports write request headers, so the job
sends no credentials at all. Turn authentication off in the container instead,
as the companion template's `AUTH_ENABLED=false` does. See
[OPTIONAL_SCANNERS.md](OPTIONAL_SCANNERS.md#zap-api-scan).

## Should I run Scorecard on every pull request?

No. Each run re-scores the whole repository against the GitHub API and the
results change slowly. Run it from a scheduled workflow, as this repository's
`scheduled-security.yml` does.
