#!/usr/bin/env bash

##########################################################################################
# Author: Amin Abbaspour
# Date: 2026-12-01
# License: LGPL 2.1 (https://github.com/abbaspour/oidc-bash/blob/main/LICENSE)
#
# sign.sh: signs a JWS (compact serialization) from any protected header and payload JSON, with
# openssl. Unlike sign-es256.sh and sign-rs256.sh, the header is yours: custom typ, kid, jwk or
# extra claims such as poppy_dlg. ES256/ES384 signatures are raw r||s (RFC 7518 section 3.4).
##########################################################################################

set -euo pipefail

command -v openssl >/dev/null || { echo >&2 "error: openssl not found"; exit 3; }
command -v jq >/dev/null || { echo >&2 "error: jq not found"; exit 3; }
command -v xxd >/dev/null || { echo >&2 "error: xxd not found"; exit 3; }

function usage() {
    cat <<END >&2
USAGE: $0 -f key.pem -H header_json -P payload_json [-h|?]
        -f key.pem     # private key PEM
        -H json        # protected header; must include alg. A leading @ reads it from a file
        -P json        # payload (claims). A leading @ reads it from a file, - reads stdin
        -h|?           # usage

alg: ES256, ES384, RS256, RS384, RS512, PS256, PS384, PS512

eg,
     $0 -f ec-private.pem -H '{"alg":"ES256","typ":"JWT","kid":"1"}' -P '{"iss":"me"}'
     $0 -f ec-private.pem -H '{"alg":"ES256","typ":"dlg+jwt"}' -P @claims.json
END
    exit "$1"
}

function b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }

# the argument itself, the contents of the file after @, or stdin for -
function json_arg() {
    case $1 in
    @*) cat "${1#@}" ;;
    -) cat ;;
    *) printf '%s' "$1" ;;
    esac
}

declare pem_file=''
declare header=''
declare payload=''

while getopts "f:H:P:h?" opt; do
    case ${opt} in
    f) pem_file=${OPTARG} ;;
    H) header=${OPTARG} ;;
    P) payload=${OPTARG} ;;
    h | ?) usage 0 ;;
    *) usage 1 ;;
    esac
done

[[ -f "${pem_file}" ]] || { echo >&2 "ERROR: key file missing: ${pem_file}"; usage 1; }
[[ -z "${header}" ]] && { echo >&2 "ERROR: header undefined"; usage 1; }
[[ -z "${payload}" ]] && { echo >&2 "ERROR: payload undefined"; usage 1; }

header_json=$(json_arg "${header}")
payload_json=$(json_arg "${payload}")
alg=$(jq -er '.alg' <<<"${header_json}") || { echo >&2 "ERROR: header has no alg"; exit 1; }
readonly alg

signing_input="$(jq -c . <<<"${header_json}" | tr -d '\n' | b64url).$(jq -c . <<<"${payload_json}" | tr -d '\n' | b64url)"
readonly signing_input

# openssl emits an ECDSA signature as a DER SEQUENCE { r, s }; JWS wants r and s as fixed-size big-endian values
function ec_raw() {
    local size=$1 ints r s
    ints=$(openssl asn1parse -inform DER | awk '/INTEGER/ {print $NF}' | tr -d ':')
    r=$(sed -n 1p <<<"${ints}")
    s=$(sed -n 2p <<<"${ints}")
    r=$(printf "%0$((size * 2))s" "${r: -$((size * 2))}" | tr ' ' 0)
    s=$(printf "%0$((size * 2))s" "${s: -$((size * 2))}" | tr ' ' 0)
    printf '%s%s' "${r}" "${s}" | xxd -r -p
}

declare signature=''
case ${alg} in
ES256)
    signature=$(printf '%s' "${signing_input}" | openssl dgst -sha256 -sign "${pem_file}" -binary | ec_raw 32 | b64url) ;;
ES384)
    signature=$(printf '%s' "${signing_input}" | openssl dgst -sha384 -sign "${pem_file}" -binary | ec_raw 48 | b64url) ;;
RS256 | RS384 | RS512)
    signature=$(printf '%s' "${signing_input}" | openssl dgst "-sha${alg:2}" -sign "${pem_file}" -binary | b64url) ;;
PS256 | PS384 | PS512)
    signature=$(printf '%s' "${signing_input}" | openssl dgst "-sha${alg:2}" -sign "${pem_file}" \
        -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest -binary | b64url) ;;
*) echo >&2 "ERROR: unsupported alg: ${alg}"; exit 1 ;;
esac
readonly signature
[[ -n "${signature}" ]] || { echo >&2 "ERROR: signing failed"; exit 1; }

echo "${signing_input}.${signature}"
