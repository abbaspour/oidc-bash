#!/usr/bin/env bash
# shellcheck disable=SC2154

##########################################################################################
# Author: Amin Abbaspour
# Date: 2022-06-12
# License: LGPL 2.1 (https://github.com/abbaspour/oidc-bash/blob/main/LICENSE)
#
# decode-jws.sh: prints the payload of a JWS (the default), its protected header (-H), or
# both as {header, payload} (-a). The token is the argument, or stdin, or $access_token.
##########################################################################################

command -v jq >/dev/null || { echo >&2 "error: jq not found"; exit 3; }

declare part=payload
while getopts "Hah?" opt; do
    case ${opt} in
    H) part=header ;;
    a) part=both ;;
    h | ?)
        cat <<END >&2
USAGE: $0 [-H|-a] [jwt]
        -H             # print the protected header instead of the payload
        -a             # print {header, payload}
        -h|?           # usage
END
        exit 0 ;;
    *) exit 1 ;;
    esac
done
shift $((OPTIND - 1))

if [[ $# -ge 1 ]]; then
    jwt=$1
elif [[ ! -t 0 ]]; then
    read -r jwt
else
    jwt=$access_token
fi

case ${part} in
payload) jq -Rr 'split(".")[1] | gsub("-";"+") | gsub("_";"/") | gsub("%3D";"=") | @base64d | fromjson' <<<"${jwt}" ;;
header) jq -Rr 'split(".")[0] | gsub("-";"+") | gsub("_";"/") | gsub("%3D";"=") | @base64d | fromjson' <<<"${jwt}" ;;
both) jq -R '(split(".") | map(gsub("-";"+") | gsub("_";"/") | gsub("%3D";"=")) ) as $p
             | {header: ($p[0] | @base64d | fromjson), payload: ($p[1] | @base64d | fromjson)}' <<<"${jwt}" ;;
esac
