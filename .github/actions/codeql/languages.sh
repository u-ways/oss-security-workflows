#!/usr/bin/env bash
# The CodeQL languages to analyse. With codeql-languages set, those (Plan has
# validated them). Otherwise they are detected from the git-tracked files under
# the working directory that no exclude-paths entry covers, by file extension.
# actions runs only when listed, because zizmor and actionlint already cover
# workflows. Languages whose extraction runs repository build tooling or needs a
# build are skipped with a warning naming the language and the reason.
#
# Reads:  OSW_LANGUAGES (codeql-languages), OSW_WORKING_DIRECTORY,
#         OSW_EXCLUDE_PATHS (one prefix per line).
# Writes: output languages (space-separated, possibly empty); warnings, a notice
#         and a summary line when nothing is left to analyse.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
lib="$script_dir/../lib"
# shellcheck source=SCRIPTDIR/../lib/common.sh
source "$lib/common.sh"
# shellcheck source=SCRIPTDIR/../lib/paths.sh
source "$lib/paths.sh"

wd=$(osw_path_normalise "${OSW_WORKING_DIRECTORY:-.}")
listed=$(osw_split_paths "${OSW_LANGUAGES:-}" | paste -sd' ' -)
if [[ -n $listed ]]; then
  osw_output languages "$listed"
  exit 0
fi

# language_of <file>: the CodeQL language of a file, or "skip:<language>".
language_of() {
  case ${1,,} in
    *.py | *.pyi) echo python ;;
    *.js | *.jsx | *.mjs | *.cjs | *.ts | *.tsx | *.mts | *.cts | *.vue) echo javascript-typescript ;;
    *.rb | *.erb | *.gemspec) echo ruby ;;
    *.c | *.h | *.cc | *.cpp | *.cxx | *.hh | *.hpp | *.hxx) echo c-cpp ;;
    *.go) echo skip:go ;;
    *.swift) echo skip:swift ;;
    *.java | *.kt | *.kts) echo skip:java-kotlin ;;
    *.cs) echo skip:csharp ;;
    *.rs) echo skip:rust ;;
  esac
}

mapfile -t prefixes < <(osw_exclude_paths "${OSW_EXCLUDE_PATHS:-}")
declare -A found=()
pathspec=()
[[ $wd == . ]] || pathspec=(-- "$wd")
while IFS= read -r -d '' file; do
  excluded=0
  for prefix in "${prefixes[@]}"; do
    if osw_path_under "$file" "$prefix"; then
      excluded=1
      break
    fi
  done
  [[ $excluded == 0 ]] || continue
  language=$(language_of "$file")
  [[ -z $language ]] || found["$language"]=1
done < <(git ls-files -z "${pathspec[@]}")

languages=()
for language in actions c-cpp javascript-typescript python ruby; do
  [[ -z ${found[$language]:-} ]] || languages+=("$language")
done
for skipped in go swift java-kotlin csharp rust; do
  [[ -n ${found["skip:$skipped"]:-} ]] || continue
  case $skipped in
    go | swift) why="it needs a build, which this workflow does not run" ;;
    *) why="its extraction runs repository build tooling (Gradle or Maven, dotnet restore or build.rs), which this workflow does not run" ;;
  esac
  osw_warn "CodeQL skipped $skipped: $why. Opengrep still scans it in the SAST job." "Security: codeql"
done
if [[ ${#languages[@]} -eq 0 ]]; then
  osw_notice "CodeQL found no supported language in $wd, so it analysed nothing." "Security: codeql"
  osw_summary "CodeQL found no supported language in \`$wd\`."
fi
osw_output languages "${languages[*]}"
