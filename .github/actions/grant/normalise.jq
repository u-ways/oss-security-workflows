# grant JSON to a findings document. A denied licence is HIGH, a package with no
# detected licence LOW (except GitHub Actions references, which never carry
# licence data); allowed packages are not findings. The package URL comes
# from the SBOM ($packages: the syft normaliser's output) and is an alias, with
# and without its version, so exclusions may name the package or its URL.
# $wd: the working directory, to make locations repository-relative.
def repo_path:
  if . == null then null
  else ltrimstr("/") as $p | if $wd == "" or $wd == "." then $p else ($wd | rtrimstr("/")) + "/" + $p end
  end;

def purl_of($pkg):
  first($packages[0].packages[]? | select(.name == $pkg.name and .version == $pkg.version) | .purl) // null;

def versionless: if . == null then null else sub("@[^@/]*$"; "") | sub("\\?.*$"; "") end;

{
  schema: "oss-security-workflows/findings/v1",
  tool: {name: "grant", version: (.version // "unknown")},
  scan: "licences",
  slug: "",
  target: {kind: "repository", ref: $wd},
  findings: [
    .run.targets[]?.evaluation.findings.packages[]?
    | . as $pkg
    | purl_of($pkg) as $purl
    | ([$pkg.licenses[]?.id] | map(select(. != null))) as $ids
    # References to GitHub Actions carry no licence data; they are never "unlicensed".
    | select($pkg.decision == "deny" or (($ids | length) == 0 and ($pkg.type | test("^github-action") | not)))
    | {
        id: $pkg.name,
        aliases: ([$purl, ($purl | versionless)] | map(select(. != null)) | unique),
        rule: (if $pkg.decision == "deny" then "denied-licence" else "no-licence" end),
        severity: (if $pkg.decision == "deny" then "HIGH" else "LOW" end),
        title: (if $pkg.decision == "deny" then "Denied licence: \($ids | join(", "))" else "No licence detected" end),
        location: {path: ($pkg.locations[0] | repo_path), line: null},
        package: {name: $pkg.name, version: $pkg.version, type: $pkg.type, purl: $purl, fixed_in: []},
        fixable: false,
        url: (if $pkg.decision == "deny" then ([$pkg.licenses[]?.reference | select(. != null and startswith("https://"))] | first) else null end),
        excluded: null
      }
  ],
  notes: []
}
