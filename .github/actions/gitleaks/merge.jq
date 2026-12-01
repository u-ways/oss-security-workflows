# Merges gitleaks' working-tree report (.[0]) and history report (.[1]), run
# with jq -s, keeping the history finding, which names the commit, for each
# secret both scans found. A tree finding matches a history finding of the same
# file and rule at the same start line or, when a later commit in the change
# moved the line, with the same entropy: --redact hides the value, but the same
# value always has the same entropy. Each history finding absorbs at most one
# tree finding, so a value repeated on other lines stays a finding of its own.
#
# Output: {findings: [gitleaks findings], aliases: {<history fingerprint>:
# [<working-tree fingerprint of a moved line>]}}.
def line_key: "\(.File)\u0000\(.RuleID)\u0000\(.StartLine)";
def secret_key: "\(.File)\u0000\(.RuleID)\u0000\(.Entropy)";

(.[0] // []) as $tree
| (.[1] // []) as $history
| ($history | map(line_key)) as $history_lines
| ($tree | map(line_key)) as $tree_lines
| reduce ($tree[] | select(line_key as $k | $history_lines | index($k) | not)) as $moved (
    {used: [$history[] | line_key as $k | $tree_lines | index($k) != null], tree: [], aliases: {}};
    ($moved | secret_key) as $k
    | (first(range(0; $history | length) as $i | select((.used[$i] | not) and ($history[$i] | secret_key) == $k) | $i) // null) as $i
    | if $i == null then .tree += [$moved]
      else .used[$i] = true | .aliases[$history[$i].Fingerprint] += [$moved.Fingerprint]
      end)
| {findings: (($history + .tree) | unique_by(.File, .StartLine, .RuleID, .Fingerprint)), aliases}
