# shellcheck shell=bash
# Time-boxed exclusions: lines of ID,YYYY-MM-DD[,reason]. Blank lines and lines
# starting with # are ignored; CRLF line ends are accepted. An exclusion is
# active while today (UTC) is before its date, and may last at most 366 days.
# Source it; it defines functions only.
#
# Reads: OSW_TODAY (YYYY-MM-DD; default: today in UTC).

OSW_EXCLUSION_ID_PATTERN='^[A-Za-z0-9@][A-Za-z0-9:._/@+!%-]*$'
OSW_EXCLUSION_MAX_DAYS=366

osw_today() { printf '%s' "${OSW_TODAY:-$(date -u +%F)}"; }

# osw__epoch_day <YYYY-MM-DD>: days since 1970-01-01, or fails on an invalid date.
osw__epoch_day() {
  local date=$1 normalised
  [[ $date =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || return 1
  normalised=$(date -u -d "$date" +%F 2>/dev/null) || return 1
  [[ $normalised == "$date" ]] || return 1
  printf '%s' $(($(date -u -d "$date" +%s) / 86400))
}

# osw__exclusion_lines <raw>: "<line number> <id> <date> <reason>", fields joined by the unit
# separator (0x1f) so empty fields survive read, for every
# line that is not blank or a comment; a malformed line has an empty date field
# and its raw text as the reason.
osw__exclusion_lines() {
  local raw=$1 line number=0 id date reason rest
  while IFS= read -r line || [[ -n $line ]]; do
    number=$((number + 1))
    line=${line%$'\r'}
    line=$(osw_trim "$line")
    [[ -z $line || $line == '#'* ]] && continue
    if [[ $line != *,* ]]; then
      printf '%s\x1f%s\x1f\x1f%s\n' "$number" "" "$line"
      continue
    fi
    id=$(osw_trim "${line%%,*}")
    rest=${line#*,}
    if [[ $rest == *,* ]]; then
      date=$(osw_trim "${rest%%,*}")
      reason=$(osw_trim "${rest#*,}")
    else
      date=$(osw_trim "$rest")
      reason=""
    fi
    [[ -n $date ]] || date="-"
    printf '%s\x1f%s\x1f%s\x1f%s\n' "$number" "$id" "$date" "$reason"
  done <<<"$raw"
  return 0
}

# osw_exclusions_check <input name> <raw>: prints one problem per line and fails
# when there is any. Expired lines are not problems (see osw_exclusions_expired).
osw_exclusions_check() {
  local input=$1 raw=$2 today_day number id date reason day problems=0
  local form="use ID,YYYY-MM-DD[,reason], for example CVE-2026-1234,2027-01-31,waiting for upstream"
  today_day=$(osw__epoch_day "$(osw_today)")
  declare -A first_line=()
  while IFS=$'\x1f' read -r number id date reason; do
    if [[ -z $date ]]; then
      printf '%s line %s: "%s" is not an exclusion; %s.\n' "$input" "$number" "$reason" "$form"
      problems=1
      continue
    fi
    if [[ -z $id || ! $id =~ $OSW_EXCLUSION_ID_PATTERN ]]; then
      printf '%s line %s: "%s" is not a valid ID (letters, digits and : . _ / @ + ! %% -, starting with a letter, digit or @); %s.\n' "$input" "$number" "$id" "$form"
      problems=1
    fi
    if ! day=$(osw__epoch_day "$date"); then
      printf '%s line %s: "%s" is not a calendar date in the form YYYY-MM-DD; %s.\n' "$input" "$number" "$date" "$form"
      problems=1
    elif ((day - today_day > OSW_EXCLUSION_MAX_DAYS)); then
      printf '%s line %s: %s is more than %s days away; exclusions may last at most %s days, so renew them when they expire.\n' "$input" "$number" "$date" "$OSW_EXCLUSION_MAX_DAYS" "$OSW_EXCLUSION_MAX_DAYS"
      problems=1
    fi
    if [[ -n $id ]]; then
      if [[ -n ${first_line[$id]:-} ]]; then
        printf '%s line %s: %s is already excluded on line %s; list each ID once.\n' "$input" "$number" "$id" "${first_line[$id]}"
        problems=1
      else
        first_line[$id]=$number
      fi
    fi
  done < <(osw__exclusion_lines "$raw")
  return "$problems"
}

# osw_exclusions_json <raw>: every well-formed line as a JSON array of
# {id, until, reason, line, active}. Run osw_exclusions_check first.
osw_exclusions_json() {
  local raw=$1 today_day number id date reason day active
  today_day=$(osw__epoch_day "$(osw_today)")
  while IFS=$'\x1f' read -r number id date reason; do
    day=$(osw__epoch_day "$date") || continue
    if ((today_day < day)); then active=true; else active=false; fi
    jq -nc --arg id "$id" --arg until "$date" --arg reason "$reason" --argjson line "$number" --argjson active "$active" \
      '{id: $id, until: $until, reason: $reason, line: $line, active: $active}'
  done < <(osw__exclusion_lines "$raw") | jq -sc '.'
}

# osw_exclusions_active <raw>: the active exclusions as a JSON array.
osw_exclusions_active() {
  osw_exclusions_json "$1" | jq -c '[.[] | select(.active) | del(.active, .line)]'
}

# osw_exclusions_expired <input name> <raw> [sources json]: one message per
# expired line. For exclusions merged from several inputs, sources maps an ID to
# the input it came from; an ID without an entry names <input name>.
osw_exclusions_expired() {
  local input=$1 sources=${3:-}
  [[ -n $sources ]] || sources='{}'
  osw_exclusions_json "$2" | jq -r --arg default "$input" --argjson sources "$sources" \
    '.[] | select(.active | not) | ($sources[.id] // $default) as $input
      | (if $sources[.id] != null then "\($input): " else "\($input) line \(.line): " end) as $where
      | "\($where)the exclusion of \(.id) expired on \(.until); remove the line from \($input) or renew it with a new date."'
}
