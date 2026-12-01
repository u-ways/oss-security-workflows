#!/usr/bin/env bash
command=$1
# ruleid: bash-eval-dynamic
eval "$command"
# ruleid: bash-eval-dynamic
eval $command
# ok: bash-eval-dynamic
eval "set -o pipefail"
