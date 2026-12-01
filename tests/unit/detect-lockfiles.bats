#!/usr/bin/env bats
# Tests for .github/actions/syft/detect-lockfiles.sh: each manifest rule, pruned
# and excluded paths, relaxed mode and the zero-package check.

load helpers

setup() {
  repo="$BATS_TEST_TMPDIR/repo"
  mkdir -p "$repo"
}

# detect <mode> [NAME=value...]: run the check from the temporary repository.
detect() {
  local mode=$1
  shift
  osw_run PATH="$PATH" OSW_DETECT_MODE="$mode" "$@" bash -c 'cd "$0" && exec "$@"' "$repo" "$OSW_ACTIONS/syft/detect-lockfiles.sh"
}

write() { # write <path> <content>
  mkdir -p "$repo/$(dirname "$1")"
  printf '%s\n' "$2" >"$repo/$1"
}

packages() { # packages <name...>: a normalised package list
  printf '%s\n' "$@" | jq -R '{name: ., version: "1.0.0", type: "npm"}' | jq -s '{packages: .}' >"$BATS_TEST_TMPDIR/packages.json"
}

@test "a package.json with dependencies and no lockfile fails, naming the file and the lockfiles looked for" {
  write web/package.json '{"name": "web", "dependencies": {"lodash": "4.17.21"}}'
  detect lockfiles
  assert_failure
  assert_output_contains "web/package.json declares dependencies but has no lockfile in its directory or above: commit one of package-lock.json, npm-shrinkwrap.json, yarn.lock, pnpm-lock.yaml or bun.lock."
}

@test "each npm lockfile satisfies a package.json" {
  for lock in package-lock.json npm-shrinkwrap.json yarn.lock pnpm-lock.yaml bun.lock; do
    rm -rf "$repo"
    write package.json '{"devDependencies": {"x": "1"}}'
    write "$lock" '{}'
    detect lockfiles
    assert_success
  done
}

@test "a workspace member is covered by a lockfile at the repository root" {
  write packages/api/pyproject.toml $'[project]\nname = "api"\ndependencies = ["fastapi"]'
  write uv.lock 'version = 1'
  detect lockfiles
  assert_success
}

@test "a member scanned on its own fails when its only lockfile lies above working-directory, naming where to scan from" {
  write packages/api/pyproject.toml $'[project]\nname = "api"\ndependencies = ["pyyaml"]'
  write uv.lock 'version = 1'
  detect lockfiles OSW_WORKING_DIRECTORY=packages/api
  assert_failure
  assert_output_contains "packages/api/pyproject.toml is covered only by a lockfile in ., above working-directory packages/api, and syft scans only packages/api: set working-directory to . (the workspace root), or commit a lockfile under packages/api."
}

@test "a lockfile above working-directory only warns when lockfiles are not required" {
  write packages/api/package.json '{"name": "api", "dependencies": {"lodash": "4.17.21"}}'
  write packages/package-lock.json '{}'
  detect lockfiles OSW_WORKING_DIRECTORY=packages/api OSW_REQUIRE_LOCKFILES=false
  assert_success
  assert_output_contains "::warning title=Security: SCA::packages/api/package.json is covered only by a lockfile in packages, above working-directory packages/api" "(sca-require-lockfiles is false, so this only warns)"
}

@test "a lockfile between the manifest and working-directory covers the manifest" {
  write services/api/src/pyproject.toml $'[project]\nname = "api"\ndependencies = ["fastapi"]'
  write services/api/uv.lock 'version = 1'
  detect lockfiles OSW_WORKING_DIRECTORY=services/api
  assert_success
}

@test "relaxed mode only warns about a missing lockfile" {
  write package.json '{"dependencies": {"lodash": "4.17.21"}}'
  detect lockfiles OSW_REQUIRE_LOCKFILES=false
  assert_success
  assert_output_contains "::warning title=Security: SCA::package.json declares dependencies but has no lockfile" "(sca-require-lockfiles is false, so this only warns)"
}

@test "a Pipfile with packages and no Pipfile.lock fails naming the Pipfile" {
  write svc/Pipfile $'[packages]\nrequests = "*"'
  detect lockfiles
  assert_failure
  assert_output_contains "svc/Pipfile declares packages but has no Pipfile.lock"
}

@test "pyproject.toml dependency forms are recognised" {
  write a/pyproject.toml $'[project]\nname = "a"\n[project.optional-dependencies]\ndev = ["pytest"]'
  write b/pyproject.toml $'[dependency-groups]\ndev = ["ruff"]'
  write c/pyproject.toml $'[tool.poetry.dependencies]\npython = "^3.12"\nrequests = "*"'
  write d/pyproject.toml $'[tool.poetry.dependencies]\npython = "^3.12"'
  detect lockfiles
  assert_failure
  assert_output_contains "a/pyproject.toml declares" "b/pyproject.toml declares" "c/pyproject.toml declares"
  refute_output_contains "d/pyproject.toml"
}

@test "requirements files count as Python lockfiles" {
  write pyproject.toml $'[project]\nname = "x"\ndependencies = ["requests"]'
  write requirements-dev.txt 'requests==2.32.3'
  detect lockfiles
  assert_success
}

@test "Gemfile and composer.json need their lockfiles; php and extensions alone do not count" {
  write ruby/Gemfile $'source "https://rubygems.org"\ngem "rails"'
  write php/composer.json '{"require": {"php": ">=8.3", "ext-json": "*", "monolog/monolog": "^3"}}'
  write php2/composer.json '{"require": {"php": ">=8.3", "ext-json": "*"}}'
  detect lockfiles
  assert_failure
  assert_output_contains "ruby/Gemfile declares gems but has no Gemfile.lock" "php/composer.json requires packages but has no composer.lock"
  refute_output_contains "php2/composer.json"
}

@test "Maven, Gradle, Cargo and .NET projects without lockfiles only warn" {
  write java/pom.xml '<project/>'
  write kt/build.gradle.kts 'plugins {}'
  write rs/Cargo.toml $'[package]\nname = "rs"\n[dependencies]\nserde = "1"'
  write net/app.csproj '<Project><ItemGroup><PackageReference Include="Newtonsoft.Json" Version="13.0.3" /></ItemGroup></Project>'
  detect lockfiles
  assert_success
  assert_output_contains "java/pom.xml: transitive Maven dependencies are not scanned without a build; commit an SBOM or a lockfile" \
    "kt/build.gradle.kts has no gradle.lockfile" "rs/Cargo.toml has no Cargo.lock" "net/app.csproj has no packages.lock.json"
}

@test "manifests only under excluded or pruned paths are not checked" {
  write tests/fixtures/sca/planted/package.json '{"dependencies": {"lodash": "4.17.15"}}'
  write node_modules/x/package.json '{"dependencies": {"y": "1"}}'
  write .oss-security-workflows/package.json '{"dependencies": {"y": "1"}}'
  detect lockfiles OSW_EXCLUDE_PATHS=$'tests/fixtures\n.oss-security-workflows'
  assert_success
  refute_output_contains "package.json"
  packages
  detect packages OSW_EXCLUDE_PATHS=$'tests/fixtures\n.oss-security-workflows' OSW_PACKAGES="$BATS_TEST_TMPDIR/packages.json"
  assert_success
  assert_equal "$output" ""
}

@test "a manifest without dependencies passes both checks with an SBOM of only the project" {
  write package.json '{"name": "app", "private": true}'
  detect lockfiles
  assert_success
  packages app
  detect packages OSW_PACKAGES="$BATS_TEST_TMPDIR/packages.json"
  assert_success
}

@test "declared dependencies with no dependency packages fail the zero-package check" {
  write pyproject.toml $'[project]\nname = "My_App"\ndependencies = ["requests"]'
  write requirements.txt 'requests>=2'
  packages my-app
  detect packages OSW_PACKAGES="$BATS_TEST_TMPDIR/packages.json"
  assert_failure
  assert_output_contains "holds no dependency packages although manifests declare dependencies"
}

@test "declared dependencies with resolved packages pass the zero-package check" {
  write pyproject.toml $'[project]\nname = "app"\ndependencies = ["requests"]'
  packages app requests
  detect packages OSW_PACKAGES="$BATS_TEST_TMPDIR/packages.json"
  assert_success
}

@test "only the working directory is checked" {
  write other/package.json '{"dependencies": {"x": "1"}}'
  write services/api/package.json '{"name": "api"}'
  detect lockfiles OSW_WORKING_DIRECTORY=services/api
  assert_success
}
