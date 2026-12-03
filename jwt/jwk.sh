#!/usr/bin/env bash

##########################################################################################
# Author: Amin Abbaspour
# Date: 2026-12-01
# License: LGPL 2.1 (https://github.com/abbaspour/oidc-bash/blob/main/LICENSE)
#
# jwk.sh: prints the public JWK of an EC (P-256, P-384) or RSA key PEM file, or its RFC 7638
# thumbprint, which is a good kid and the keyid of RFC 9421 / Web Bot Auth signatures.
##########################################################################################

set -euo pipefail

command -v openssl >/dev/null || { echo >&2 "error: openssl not found"; exit 3; }
command -v jq >/dev/null || { echo >&2 "error: jq not found"; exit 3; }
command -v xxd >/dev/null || { echo >&2 "error: xxd not found"; exit 3; }

function usage() {
    cat <<END >&2
USAGE: $0 -f key.pem [-t] [-K] [-a alg] [-u use] [-h|?]
        -f key.pem     # private or public key PEM (EC P-256, P-384 or RSA)
        -t             # print the RFC 7638 thumbprint instead of the JWK
        -K             # add kid (the thumbprint) to the JWK
        -a alg         # add alg to the JWK, eg. ES256, PS256
        -u use         # add use to the JWK (default sig when -a is given)
        -h|?           # usage

eg,
     $0 -f ec-private.pem -K -a ES256
     $0 -f ec-private.pem -t
END
    exit "$1"
}

function b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
function hex_to_b64url() { xxd -r -p | b64url; }

declare pem_file=''
declare alg=''
declare use=''
declare -i opt_thumbprint=0
declare -i opt_kid=0

while getopts "f:a:u:tKh?" opt; do
    case ${opt} in
    f) pem_file=${OPTARG} ;;
    a) alg=${OPTARG} ;;
    u) use=${OPTARG} ;;
    t) opt_thumbprint=1 ;;
    K) opt_kid=1 ;;
    h | ?) usage 0 ;;
    *) usage 1 ;;
    esac
done

[[ -z "${pem_file}" ]] && { echo >&2 "ERROR: key file undefined"; usage 1; }
[[ -f "${pem_file}" ]] || { echo >&2 "ERROR: key file missing: ${pem_file}"; usage 1; }

# accept a private or a public PEM
declare -a pubin=()
grep -q 'PUBLIC KEY' "${pem_file}" && pubin=(-pubin)

key_text=$(openssl pkey "${pubin[@]}" -in "${pem_file}" -noout -text 2>/dev/null) ||
    { echo >&2 "ERROR: not a key PEM: ${pem_file}"; exit 1; }

declare required=''
declare crv=''
if grep -q 'prime256v1\|P-256' <<<"${key_text}"; then crv='P-256'; size=32
elif grep -q 'secp384r1\|P-384' <<<"${key_text}"; then crv='P-384'; size=48
fi

if [[ -n "${crv}" ]]; then
    # the uncompressed point is 04 || x || y, the last 2*size+1 bytes of the SPKI
    point=$(openssl pkey "${pubin[@]}" -in "${pem_file}" -pubout -outform DER 2>/dev/null | tail -c $((size * 2 + 1)) | xxd -p | tr -d '\n')
    x=$(echo "${point:2:$((size * 2))}" | hex_to_b64url)
    y=$(echo "${point:$((size * 2 + 2)):$((size * 2))}" | hex_to_b64url)
    required=$(jq -cn --arg crv "${crv}" --arg x "${x}" --arg y "${y}" '{crv:$crv,kty:"EC",x:$x,y:$y}')
elif grep -qi 'modulus' <<<"${key_text}"; then
    n=$(openssl rsa "${pubin[@]}" -in "${pem_file}" -noout -modulus 2>/dev/null | cut -d= -f2 | hex_to_b64url)
    e_dec=$(grep -i 'exponent' <<<"${key_text}" | head -1 | awk '{print $2}')
    e_hex=$(printf '%x' "${e_dec}")
    ((${#e_hex} % 2)) && e_hex="0${e_hex}"
    e=$(echo "${e_hex}" | hex_to_b64url)
    required=$(jq -cn --arg n "${n}" --arg e "${e}" '{e:$e,kty:"RSA",n:$n}')
else
    echo >&2 "ERROR: unsupported key type in ${pem_file}: need EC P-256, P-384 or RSA"
    exit 1
fi
readonly required

# RFC 7638: SHA-256 over the required members, sorted, no whitespace (jq -cS)
thumbprint=$(printf '%s' "${required}" | jq -cS . | tr -d '\n' | openssl dgst -sha256 -binary | b64url)
readonly thumbprint

if [[ ${opt_thumbprint} -eq 1 ]]; then
    echo "${thumbprint}"
    exit 0
fi

[[ -z "${use}" && -n "${alg}" ]] && use=sig
kid=''
[[ ${opt_kid} -eq 1 ]] && kid=${thumbprint}

jq -c --arg kid "${kid}" --arg alg "${alg}" --arg use "${use}" \
    '. + (if $kid != "" then {kid:$kid} else {} end) + (if $alg != "" then {alg:$alg} else {} end) + (if $use != "" then {use:$use} else {} end)' \
    <<<"${required}"
