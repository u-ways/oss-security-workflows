# syft JSON to a package list with repository-relative locations: syft records
# locations relative to its scan root with a leading "/", so it is stripped and
# the working directory prefixed. $wd is the working directory ("." for the root);
# for an image, pass $wd as "" to keep paths inside the image.
def repo_path($wd):
  ltrimstr("/") as $p
  | if $wd == "" or $wd == "." then $p else ($wd | rtrimstr("/")) + "/" + $p end;

def packages($wd):
  [.artifacts[]? | {
      name,
      version,
      type,
      purl: (.purl // null),
      licenses: ([.licenses[]? | .spdxExpression // .value] | map(select(. != null and . != "")) | unique),
      locations: ([.locations[]?.path | repo_path($wd)] | unique)
    }]
  | sort_by(.type, .name, .version);

{packages: packages($wd)}
