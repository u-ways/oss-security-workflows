#!/usr/bin/env bash
# Checks the end-to-end calls of security.yml: every call job succeeded, and each
# call's downloaded reports hold what tests/e2e/expectations.json says. A planted
# report with no findings fails by name, because that is what a scanner that
# silently skipped its fixture looks like.
#
# Usage: tests/e2e/assert.sh <reports dir> [needs json]
#
# Reads:  OSW_EXPECTATIONS (default: tests/e2e/expectations.json),
#         GITHUB_EVENT_NAME (event-gated calls and their outputs),
#         OSW_PLANTED_SECRET (a value no artifact may contain; by default the
#         api_key value in tests/fixtures/secrets/planted/settings.py).
# Writes: one line per check; error annotations; exit 1 on any failure.
set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
reports=${1:?usage: assert.sh <reports dir> [needs json]}
needs=${2:-'{}'}
expectations=${OSW_EXPECTATIONS:-$repo_root/tests/e2e/expectations.json}
failures=0

fail() {
  echo "::error title=E2E::$1"
  failures=$((failures + 1))
}
ok() { echo "ok: $1"; }

# Every e2e call job must have succeeded: planted calls run with empty gates and
# clean calls with the default gates. An event-gated call (event_gated in the
# expectations) may be skipped on any other event.
event=${GITHUB_EVENT_NAME:-}
while IFS=$'\t' read -r job result; do
  [[ -n $job ]] || continue
  gated=$(jq -r --arg j "$job" '.event_gated[$j] // empty' "$expectations")
  if [[ $result == success ]]; then
    ok "$job succeeded"
  elif [[ -n $gated && $event != "$gated" && $result == skipped ]]; then
    ok "$job skipped: it runs on $gated events only"
  else
    fail "$job ended $result; every e2e call must succeed"
  fi
done < <(jq -r 'to_entries[] | select(.key | startswith("e2e-")) | [.key, .value.result] | @tsv' <<<"$needs")

# Workflow outputs of calls, read through the needs context on the events the
# calls run on.
while IFS= read -r job; do
  [[ -n $job ]] || continue
  gated=$(jq -r --arg j "$job" '.event_gated[$j] // empty' "$expectations")
  if [[ -n $gated && $event != "$gated" ]]; then
    ok "$job: outputs not checked on ${event:-this} event"
    continue
  fi
  problems=$(jq -r --arg j "$job" --argjson needs "$needs" '
    .outputs[$j] as $e | ($needs[$j].outputs // {}) as $o
    | ($e | to_entries[] | select(.key != "results") | select(($o[.key] // "") != .value)
        | "\($j): output \(.key) is \(($o[.key] // "") | tojson), expected \(.value | tojson)"),
      (($o.results // "{}" | (try fromjson catch {})) as $r
        | ($e.results // {}) | to_entries[] | .key as $k | .value | to_entries[]
        | select(($r[$k][.key] // null) != .value)
        | "\($j): results.\($k).\(.key) is \(($r[$k][.key] // null) | tojson), expected \(.value | tojson)")' "$expectations")
  if [[ -n $problems ]]; then
    while IFS= read -r problem; do fail "$problem"; done <<<"$problems"
  else
    ok "$job: its outputs hold what was expected"
  fi
done < <(jq -r '.outputs // {} | keys[]' "$expectations")

check_report() { # check_report <call> <tool> <expectation json>
  local call=$1 tool=$2 expect=$3 file="$reports/$2.scan.$1.json" problems
  if [[ ! -f $file ]]; then
    fail "$call: the report $tool.scan.$call.json is missing"
    return
  fi
  if [[ $call == *-planted && $(jq '.findings | length' "$file") -eq 0 ]]; then
    fail "$call: the planted report $tool.scan.$call.json is empty; the scanner found nothing in its fixture"
    return
  fi
  problems=$(jq -r --argjson e "$expect" --arg name "$tool.scan.$call.json" '
    . as $doc
    | (($e.ids // [])[] as $want
      | select(([$doc.findings[] | select(.id == $want.id
          and (($want.path // null) == null or .location.path == $want.path)
          and (($want.line // null) == null or .location.line == $want.line)
          and (($want.severity // null) == null or .severity == $want.severity)
          and (($want.title_prefix // null) == null or (.title | startswith($want.title_prefix)))
          and (($want.endpoint // null) == null or .location.endpoint == $want.endpoint))] | length) == 0)
      | "\($name) has no finding \($want | tojson)")
    ,
    (($e.fixable_high_or_above // [])[] as $pkg
      | select(([$doc.findings[] | select(.package.name == $pkg and (.severity == "HIGH" or .severity == "CRITICAL") and ((.package.fixed_in // []) | length) > 0)] | length) == 0)
      | "\($name) has no High or Critical finding with a fixed version for \($pkg)")
    ,
    (if ($e | has("default_breached")) and $doc.gate.default.breached != $e.default_breached then "\($name): gate.default.breached is \($doc.gate.default.breached), expected \($e.default_breached)" else empty end),
    (if ($e | has("gate_breached")) and $doc.gate.breached != $e.gate_breached then "\($name): gate.breached is \($doc.gate.breached), expected \($e.gate_breached)" else empty end),
    (if ($e | has("max_findings")) and ($doc.findings | length) > $e.max_findings then "\($name) has \($doc.findings | length) findings, expected at most \($e.max_findings)" else empty end),
    (($e.max_severity_findings // {}) | to_entries[] as $m
      | ([$doc.findings[] | select(.severity == $m.key)] | length) as $n
      | select($n > $m.value) | "\($name) has \($n) \($m.key) findings, expected at most \($m.value)"),
    (($e.exactly // [])[] as $x
      | ([$doc.findings[] | select(.rule == $x.rule)] | length) as $n
      | select($n != $x.count) | "\($name) has \($n) findings of rule \($x.rule), expected exactly \($x.count)"),
    (($e.notes_contain // [])[] as $note
      | select(($doc.notes // []) | index($note) | not)
      | "\($name) does not note \($note)"),
    (($e.at // [])[] as $at
      | select(([$doc.findings[] | select(.location.path == $at.path and .location.line == $at.line)] | length) == 0)
      | "\($name) has no finding at \($at.path):\($at.line)"),
    (if ($e | has("min_findings")) and ($doc.findings | length) < $e.min_findings then "\($name) has \($doc.findings | length) findings, expected at least \($e.min_findings)" else empty end),
    (if ($e.single_id // false) and ([$doc.findings[].id] | unique | length) > 1 then "\($name) has several finding IDs, expected one: \([$doc.findings[].id] | unique | join(", "))" else empty end),
    (($e.id_pattern // null) as $p | select($p != null) | $doc.findings[] | select(.id | test($p) | not) | "\($name) has the finding ID \(.id), which does not match \($p)"),
    (($e.paths_under // null) as $p | select($p != null) | $doc.findings[] | select((.location.path // "") | startswith($p) | not) | "\($name) has a finding at \(.location.path // "no path"), outside \($p)"),
    (($e.no_finding_at // [])[] as $at
      | select(([$doc.findings[] | select(.location.path == $at.path and .location.line == $at.line)] | length) > 0)
      | "\($name) has a finding at \($at.path):\($at.line), which must be suppressed")
  ' "$file")
  if [[ -n $problems ]]; then
    while IFS= read -r problem; do fail "$call: $problem"; done <<<"$problems"
  else
    ok "$call: $tool.scan.$call.json holds what was expected"
  fi
}

check_sbom() { # check_sbom <call> <expectation json>
  local call=$1 expect=$2 name file problems matched_tool
  name=$(jq -r '.name' <<<"$expect")
  file="$reports/$name"
  if [[ ! -f $file ]]; then
    fail "$call: the SBOM $name is missing"
    return
  fi
  matched_tool=$(jq -r '.contains_matched_packages_of // empty' <<<"$expect")
  problems=$(jq -r --argjson e "$expect" --arg name "$name" '
    [.artifacts[] | {name, version, licenses: [.licenses[]?.value]}] as $pkgs
    | (if $e.only_packages then ($pkgs | map(.name) | unique - $e.only_packages)[] | "\($name) holds the package \(.), which the fixture does not declare" else empty end),
      (($e.licences // {}) | to_entries[] as $l
        | select(([$pkgs[] | select(.name == $l.key and (.licenses | index($l.value)))] | length) == 0)
        | "\($name) does not record the licence \($l.value) for \($l.key)")
  ' "$file")
  if [[ -n $matched_tool ]]; then
    local report="$reports/$matched_tool.scan.$call.json"
    problems+=$(jq -r --slurpfile sbom "$file" --arg name "$name" '
      [$sbom[0].artifacts[] | "\(.name)@\(.version)"] as $have
      | [.findings[].package | select(. != null) | "\(.name)@\(.version)"] | unique[]
      | select(. as $p | $have | index($p) | not)
      | "\($name) lacks the matched package \(.)"' "$report" 2>/dev/null || echo "$report is missing")
  fi
  if [[ -n $problems ]]; then
    while IFS= read -r problem; do [[ -n $problem ]] && fail "$call: $problem"; done <<<"$problems"
  else
    ok "$call: $name holds what was expected"
  fi
}

while IFS= read -r call; do
  while IFS=$'\t' read -r tool expect; do
    check_report "$call" "$tool" "$expect"
  done < <(jq -r --arg c "$call" '.calls[$c].reports | to_entries[] | [.key, (.value | tojson)] | @tsv' "$expectations")
  sbom=$(jq -c --arg c "$call" '.calls[$c].sbom // empty' "$expectations")
  [[ -z $sbom ]] || check_sbom "$call" "$sbom"
  while IFS= read -r name; do
    [[ -n $name ]] || continue
    if [[ -e $reports/$name ]]; then fail "$call: the artifact $name must not exist"; else ok "$call: no artifact $name"; fi
  done < <(jq -r --arg c "$call" '.calls[$c].absent // [] | .[]' "$expectations")
done < <(jq -r '.calls | keys[]' "$expectations")

# Image calls: their outputs come through the needs context.
while IFS= read -r job; do
  [[ -n $job ]] || continue
  expect=$(jq -c --arg j "$job" '.images[$j]' "$expectations")
  outputs=$(jq -c --arg j "$job" '.[$j].outputs // {}' <<<"$needs")
  if [[ $(jq -r '.load_matches_image_id // false' <<<"$expect") == true ]]; then
    tar="$reports/$(jq -r '.tar' <<<"$expect")"
    wanted=$(jq -r '.["image-id"] // ""' <<<"$outputs")
    if [[ ! -f $tar ]]; then
      fail "$job: the image tar $(basename "$tar") is missing"
    else
      loaded=$(docker load -i "$tar" | sed -nE 's/^Loaded image: (.*)$/\1/p' | head -n1)
      actual=$(docker image inspect --format '{{.Id}}' "$loaded" 2>/dev/null || true)
      if [[ -n $wanted && $actual == "$wanted" ]]; then ok "$job: docker load gives the image-id output $wanted"; else fail "$job: docker load gives $actual, but the image-id output is ${wanted:-empty}"; fi
    fi
  fi
  minimum=$(jq -r '.min_critical // empty' <<<"$expect")
  if [[ -n $minimum ]]; then
    counts=$(jq -r '.["image-counts"] // "{}"' <<<"$outputs")
    if jq -e --argjson n "$minimum" '.critical >= $n and (.fixable | type) == "object" and (.fixable | keys) == ["critical", "high", "low", "medium", "unknown"]' <<<"$counts" >/dev/null 2>&1; then
      ok "$job: image-counts $counts"
    else
      fail "$job: image-counts $counts needs critical >= $minimum and a fixable object with the five severities"
    fi
  fi
  if [[ $(jq -r '.registry_digest // false' <<<"$expect") == true ]]; then
    digest=$(jq -r '.["image-digest"] // ""' <<<"$outputs")
    if [[ $digest =~ ^sha256:[0-9a-f]{64}$ ]]; then ok "$job: image-digest $digest"; else fail "$job: image-digest \"$digest\" is not a sha256 digest"; fi
  fi
done < <(jq -r '.images // {} | keys[]' "$expectations")

# The planted secret values (gitleaks and TruffleHog fixtures) must appear in no
# artifact. They are read from the fixture files and never printed.
planted_values=()
if [[ -n ${OSW_PLANTED_SECRET:-} ]]; then
  planted_values+=("$OSW_PLANTED_SECRET")
else
  planted_file="$repo_root/tests/fixtures/secrets/planted/settings.py"
  [[ ! -f $planted_file ]] || planted_values+=("$(sed -nE 's/^api_key = "([^"]+)"$/\1/p' "$planted_file")")
  planted_file="$repo_root/tests/fixtures/trufflehog/planted/settings.env"
  [[ ! -f $planted_file ]] || planted_values+=("$(sed -nE 's/^OSW_FIXTURE_TOKEN=(oswfixture_[0-9a-f]{32})$/\1/p' "$planted_file")")
fi
for value in "${planted_values[@]}"; do
  [[ -n $value ]] || continue
  if grep -rlF -- "$value" "$reports" >/dev/null 2>&1; then
    fail "the planted secret value appears in $(grep -rlF -- "$value" "$reports" | xargs -n1 basename | LC_ALL=C sort | paste -sd, -)"
  else
    ok "the planted secret value appears in no artifact"
  fi
done

if [[ $failures -gt 0 ]]; then
  echo "$failures e2e expectation(s) failed." >&2
  exit 1
fi
echo "Every e2e expectation holds."
