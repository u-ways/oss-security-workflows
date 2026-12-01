# shellcheck shell=bash
# Container image references: one reference with a tag, a sha256 digest, or both.
# The workflow never assumes "latest". Upper-case repository names are
# lower-cased. Shared by plan-scans and resolve-image. Source it.

OSW_IMAGE_COMPONENT='[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*'
OSW_IMAGE_DOMAIN='([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*(:[0-9]+)?'

# osw_image_normalise <reference>: prints the normalised reference, or prints the
# problem and fails.
osw_image_normalise() {
  local value=$1 name tag="" digest="" last domain="" path
  if [[ -z $value ]]; then
    echo "is empty"
    return 1
  fi
  if [[ $value =~ [[:space:]] ]]; then
    echo "must be one image reference without whitespace"
    return 1
  fi
  name=$value
  if [[ $name == *@* ]]; then
    digest=${name#*@}
    name=${name%%@*}
    if [[ ! $digest =~ ^sha256:[0-9a-f]{64}$ ]]; then
      echo "has an invalid digest \"$digest\"; use sha256: and 64 lower-case hex characters"
      return 1
    fi
  fi
  last=${name##*/}
  if [[ $last == *:* ]]; then
    tag=${last#*:}
    name=${name%:*}
    if [[ ! $tag =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$ ]]; then
      echo "has an invalid tag \"$tag\""
      return 1
    fi
  fi
  if [[ -z $tag && -z $digest ]]; then
    echo "has no tag or digest; the workflow never assumes latest, so add a tag (:1.2.3), a digest (@sha256:...) or both"
    return 1
  fi
  name=$(tr '[:upper:]' '[:lower:]' <<<"$name")
  path=$name
  if [[ $name == */* ]]; then
    local first=${name%%/*}
    if [[ $first == *.* || $first == *:* || $first == localhost ]]; then
      domain=$first
      path=${name#*/}
    fi
  fi
  if [[ -n $domain && ! $domain =~ ^${OSW_IMAGE_DOMAIN}$ ]]; then
    echo "has an invalid registry \"$domain\""
    return 1
  fi
  if [[ ! $path =~ ^${OSW_IMAGE_COMPONENT}(/${OSW_IMAGE_COMPONENT})*$ ]]; then
    echo "has an invalid repository path \"$path\""
    return 1
  fi
  printf '%s%s%s' "$name" "${tag:+:$tag}" "${digest:+@$digest}"
}

# osw_image_registry <normalised reference>: the registry host (docker.io when none).
osw_image_registry() {
  local name=${1%%@*} first
  first=${name%%/*}
  if [[ $name == */* && ($first == *.* || $first == *:* || $first == localhost) ]]; then
    printf '%s' "$first"
  else
    printf 'docker.io'
  fi
}
