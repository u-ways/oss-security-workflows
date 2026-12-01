# shellcheck shell=bash
# Shared helpers for every action script. Source it; it defines functions only.
#
# Reads:  GITHUB_OUTPUT (step outputs; stdout when unset),
#         GITHUB_STEP_SUMMARY (step summary; discarded when unset).
# Writes: step outputs, workflow command annotations on stdout, summary text.

# Escape a value for the message part of a workflow command.
osw_escape_data() {
  local s=$1
  s=${s//'%'/'%25'}
  s=${s//$'\r'/'%0D'}
  s=${s//$'\n'/'%0A'}
  printf '%s' "$s"
}

# Escape a value for a property (such as title=) of a workflow command.
osw_escape_property() {
  local s
  s=$(osw_escape_data "$1")
  s=${s//','/'%2C'}
  s=${s//'::'/'%3A%3A'}
  printf '%s' "$s"
}

osw__annotate() {
  local level=$1 message=$2 title=${3-}
  if [[ -n $title ]]; then
    printf '::%s title=%s::%s\n' "$level" "$(osw_escape_property "$title")" "$(osw_escape_data "$message")"
  else
    printf '::%s::%s\n' "$level" "$(osw_escape_data "$message")"
  fi
}

# osw_error <message> [title]   (title defaults to "Security")
osw_error() { osw__annotate error "$1" "${2-Security}"; }
# osw_warn <message> [title]
osw_warn() { osw__annotate warning "$1" "${2-Security}"; }
# osw_notice <message> [title]
osw_notice() { osw__annotate notice "$1" "${2-Security}"; }

# osw_die <message> [title]: write an error annotation and exit 1.
osw_die() {
  osw_error "$@"
  exit 1
}

# osw_trim <value>: print the value without surrounding whitespace.
osw_trim() {
  local s=$1
  s=${s#"${s%%[![:space:]]*}"}
  s=${s%"${s##*[![:space:]]}"}
  printf '%s' "$s"
}

# osw_random_delimiter: a delimiter that cannot be guessed by report content.
osw_random_delimiter() {
  local hex
  hex=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  printf 'OSW_EOF_%s' "$hex"
}

# osw_print_untrusted: copy stdin, text that untrusted code wrote (the log of
# the image under test, a scanner's log), to stdout with workflow commands
# paused under a random token, so none of its lines can act as ::error::,
# ::add-mask:: or ::stop-commands::. The token is drawn after the text was
# written, so the text cannot end the pause.
osw_print_untrusted() {
  local token
  token="osw-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  printf '::stop-commands::%s\n' "$token"
  awk 1 || true # ends the last line, so the resume line stands alone
  printf '::%s::\n' "$token"
}

# osw_output <name> <value>: write one step output. Multi-line values use a
# heredoc with a random delimiter, so content can never end the value early.
osw_output() {
  local name=$1 value=$2 out_file=${GITHUB_OUTPUT:-/dev/stdout}
  if [[ $value == *$'\n'* || $value == *$'\r'* ]]; then
    osw_output_multiline "$name" "$value"
  else
    printf '%s=%s\n' "$name" "$value" >>"$out_file"
  fi
}

# osw_output_multiline <name> <value>: always use the heredoc form.
osw_output_multiline() {
  local name=$1 value=$2 out_file=${GITHUB_OUTPUT:-/dev/stdout} delimiter
  delimiter=$(osw_random_delimiter)
  while [[ $value == *"$delimiter"* ]]; do delimiter=$(osw_random_delimiter); done
  printf '%s<<%s\n%s\n%s\n' "$name" "$delimiter" "$value" "$delimiter" >>"$out_file"
}

# osw_summary <markdown>: append text to the step summary.
osw_summary() {
  local summary_file=${GITHUB_STEP_SUMMARY:-/dev/null}
  printf '%s\n' "$1" >>"$summary_file"
}

# osw_temp_dir <name>: a per-run working directory under RUNNER_TEMP (or TMPDIR).
osw_temp_dir() {
  local dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/$1"
  mkdir -p "$dir"
  printf '%s' "$dir"
}

# osw_slug <value>: the artifact slug rules. Lower-case; characters outside
# [a-z0-9._-] become "-"; runs of "-" collapse; leading and trailing "-" go; cut
# to 100 characters; a trailing "-" or "." goes. May print an empty string.
osw_slug() {
  local s
  s=$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]' | LC_ALL=C sed -E 's/[^a-z0-9._-]/-/g; s/-+/-/g; s/^-+//; s/-+$//')
  s=${s:0:100}
  while [[ $s == *- || $s == *. ]]; do s=${s%?}; done
  printf '%s' "$s"
}

# osw_scanner_config <file name> [content]: write a scanner configuration file
# under RUNNER_TEMP/osw/config, outside the workspace, and print its path.
# Scanners are given it explicitly, so they never load a configuration file from
# the repository they scan: one in a pull request could hide findings with no
# expiry and no report trail, or swap a vulnerability database.
osw_scanner_config() {
  local dir="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/osw/config"
  mkdir -p "$dir"
  printf '%s\n' "${2-}" >"$dir/$1"
  printf '%s\n' "$dir/$1"
}

# osw_repository_configs <dir> <names...>: print, one per line, each named file
# or link that exists in the directory, as a path relative to the repository root.
osw_repository_configs() {
  local base=$1 name
  shift
  for name in "$@"; do
    if [[ -e $base/$name || -L $base/$name ]]; then
      if [[ $base == . ]]; then printf '%s\n' "$name"; else printf '%s\n' "$base/$name"; fi
    fi
  done
}
