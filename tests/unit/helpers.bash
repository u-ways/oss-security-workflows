# shellcheck shell=bash
# shellcheck disable=SC2154 # status and output are set by bats run
# Shared helpers for the bats unit tests. Load with: load helpers
#
# No bats-assert dependency: the assertions below are all the suite needs.

OSW_REPO_ROOT=$(cd "$BATS_TEST_DIRNAME/../.." && pwd)
OSW_ACTIONS="$OSW_REPO_ROOT/.github/actions"
OSW_LIB="$OSW_ACTIONS/lib"
OSW_STUBS="$BATS_TEST_DIRNAME/stubs"
OSW_SAMPLES="$OSW_REPO_ROOT/tests/samples"
export OSW_REPO_ROOT OSW_ACTIONS OSW_LIB OSW_STUBS OSW_SAMPLES

# osw_run [NAME=value ...] <command> [args...]
# bats' run, with every GITHUB_*, RUNNER_* and INPUT_* variable of the host unset
# first, so the script under test sees only the variables the test passes.
osw_run() {
  local -a assignments=() unsets=()
  while [[ $# -gt 0 && $1 =~ ^[A-Za-z_][A-Za-z0-9_]*= ]]; do
    assignments+=("$1")
    shift
  done
  local name
  while IFS= read -r name; do
    case $name in
      GITHUB_* | RUNNER_* | INPUT_*) unsets+=(-u "$name") ;;
    esac
  done < <(compgen -e)
  run env "${unsets[@]}" "${assignments[@]}" "$@"
}

# osw_use_stubs <name...>: put PATH stubs first on PATH for this test. A stub with
# its own file in stubs/ uses it; any other name uses the generic recording stub.
osw_use_stubs() {
  local dir="$BATS_TEST_TMPDIR/stubbin" name
  mkdir -p "$dir"
  for name in "$@"; do
    if [[ -f $OSW_STUBS/$name ]]; then
      ln -sf "$OSW_STUBS/$name" "$dir/$name"
    else
      ln -sf "$OSW_STUBS/generic" "$dir/$name"
    fi
  done
  case ":$PATH:" in
    *":$dir:"*) ;;
    *) export PATH="$dir:$PATH" ;;
  esac
  export STUB_LOG="${STUB_LOG:-$BATS_TEST_TMPDIR/stub.log}"
  touch "$STUB_LOG"
}

# osw_stub_handler <name> <<'EOF' ... EOF: the bash body run when stub <name> is called.
osw_stub_handler() {
  local name=$1 var file
  var="STUB_$(tr '[:lower:]-' '[:upper:]_' <<<"$name")_HANDLER"
  file="$BATS_TEST_TMPDIR/handler-$name.bash"
  cat >"$file"
  export "$var=$file"
}

# osw_output_get <output file> <name>: read one value from a GITHUB_OUTPUT file,
# in the name=value or the name<<DELIMITER heredoc form.
osw_output_get() {
  local file=$1 want=$2 line name delimiter value found=0
  while IFS= read -r line || [[ -n $line ]]; do
    if [[ $line =~ ^([A-Za-z0-9_-]+)\<\<(.+)$ ]]; then
      name=${BASH_REMATCH[1]}
      delimiter=${BASH_REMATCH[2]}
      value=""
      local first=1
      while IFS= read -r line; do
        [[ $line == "$delimiter" ]] && break
        if [[ $first == 1 ]]; then
          value=$line
          first=0
        else value+=$'\n'$line; fi
      done
      if [[ $name == "$want" ]]; then
        printf '%s' "$value"
        found=1
      fi
    elif [[ $line =~ ^([A-Za-z0-9_-]+)=(.*)$ ]]; then
      if [[ ${BASH_REMATCH[1]} == "$want" ]]; then
        printf '%s' "${BASH_REMATCH[2]}"
        found=1
      fi
    fi
  done <"$file"
  [[ $found == 1 ]]
}

# osw_golden <actual file> <golden file>: compare byte for byte, or rewrite the
# golden file when OSW_UPDATE_GOLDEN=1 (just update-golden).
osw_golden() {
  local actual=$1 golden=$2
  if [[ ${OSW_UPDATE_GOLDEN:-} == 1 ]]; then
    mkdir -p "$(dirname "$golden")"
    cp "$actual" "$golden"
    return 0
  fi
  if [[ ! -f $golden ]]; then
    echo "missing golden file: $golden (run: just update-golden)" >&2
    return 1
  fi
  if ! diff -u "$golden" "$actual" >&2; then
    echo "differs from golden file: $golden (run: just update-golden, then review the diff)" >&2
    return 1
  fi
}

fail() {
  printf '%s\n' "$@" >&2
  return 1
}

assert_success() {
  if [[ $status -ne 0 ]]; then
    fail "expected success, got status $status" "output:" "$output"
  fi
}

assert_failure() {
  if [[ $status -eq 0 ]]; then
    fail "expected failure, got status 0" "output:" "$output"
  fi
}

assert_equal() {
  if [[ $1 != "$2" ]]; then
    fail "expected: $2" "actual:   $1"
  fi
}

assert_output_contains() {
  local expected
  for expected in "$@"; do
    if [[ $output != *"$expected"* ]]; then
      fail "output does not contain: $expected" "output:" "$output"
      return 1
    fi
  done
}

refute_output_contains() {
  local unexpected
  for unexpected in "$@"; do
    if [[ $output == *"$unexpected"* ]]; then
      fail "output contains: $unexpected" "output:" "$output"
      return 1
    fi
  done
}

assert_file_contains() {
  local file=$1
  shift
  local expected
  for expected in "$@"; do
    if ! grep -qF -- "$expected" "$file"; then
      fail "$file does not contain: $expected" "content:" "$(cat "$file")"
      return 1
    fi
  done
}

refute_file_contains() {
  local file=$1
  shift
  local unexpected
  for unexpected in "$@"; do
    if grep -qF -- "$unexpected" "$file"; then
      fail "$file contains: $unexpected"
      return 1
    fi
  done
}

# osw_count_lines <pattern> <file>: number of lines that contain the fixed string.
osw_count_lines() {
  grep -cF -- "$1" "$2" || true
}

# assert_text_contains <file> <text...>: like assert_file_contains, but line breaks,
# block quote markers and runs of spaces count as one space, so wrapped prose matches.
assert_text_contains() {
  local file=$1 flat expected
  shift
  flat=$(sed -E 's/^[[:space:]]*>[[:space:]]?//' "$file" | tr '\n' ' ' | tr -s ' ')
  for expected in "$@"; do
    if [[ $flat != *"$expected"* ]]; then
      fail "$file does not contain (ignoring line breaks): $expected"
      return 1
    fi
  done
}
