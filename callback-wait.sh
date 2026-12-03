#!/usr/bin/env bash

##########################################################################################
# Author: Amin Abbaspour
# Date: 2026-12-01
# License: LGPL 2.1 (https://github.com/abbaspour/oidc-bash/blob/main/LICENSE)
#
# callback-wait.sh: the other half of authorize.sh. After authorize.sh printed the URL and the
# User signed in, wait for the redirect to arrive (saved by web/public/cgi-bin/cb.sh in spool
# mode, OIDC_BASH_CALLBACK_DIR) or take the redirect URL the User pasted (-F), and check it:
#   - state is the one authorize.sh was given (-S), so the response answers our request;
#   - iss is the authorization server's issuer (-I), RFC 9207, so a mixed-up response from
#     another server is refused. This holds for error responses too.
# On success it prints {code, state, iss} (for code-exchange.sh -a). An authorization error
# (eg. access_denied) is printed as {error, error_description, ...} with exit status 2.
##########################################################################################

set -euo pipefail

command -v jq >/dev/null || { echo >&2 "error: jq not found"; exit 3; }

declare -i wait_seconds=300

function usage() {
    cat <<END >&2
USAGE: $0 -S state [-I issuer] [-L] [-D dir] [-F url] [-w seconds] [-h|?]
        -S state       # the state sent to authorize.sh -S
        -I issuer      # the issuer iss must equal (RFC 9207). Without it, iss is not checked
        -L             # lenient: with -I, accept a response that has no iss at all (a wrong iss is still refused)
        -D dir         # where cb.sh saves responses (default OIDC_BASH_CALLBACK_DIR)
        -F url         # use this redirect URL (or just its query string) instead of waiting for cb.sh
        -w seconds     # how long to wait for the callback (default ${wait_seconds})
        -h|?           # usage

exit status: 0 code received, 2 authorization error response, 1 anything else (timeout, mismatch)

eg,
     OIDC_BASH_CALLBACK_DIR=.state/callbacks $0 -S "\${state}" -I https://issuer.example.com
     $0 -S "\${state}" -I https://issuer.example.com -F 'https://agent.example.dev/callback?code=...&state=...&iss=...'
END
    exit "$1"
}

declare state=''
declare issuer=''
declare dir="${OIDC_BASH_CALLBACK_DIR:-}"
declare pasted=''
declare -i lenient=0

while getopts "S:I:LD:F:w:h?" opt; do
    case ${opt} in
    S) state=${OPTARG} ;;
    I) issuer=${OPTARG} ;;
    L) lenient=1 ;;
    D) dir=${OPTARG} ;;
    F) pasted=${OPTARG} ;;
    w) wait_seconds=${OPTARG} ;;
    h | ?) usage 0 ;;
    *) usage 1 ;;
    esac
done

[[ -z "${state}" ]] && { echo >&2 "ERROR: state undefined"; usage 1; }
# the state names the spool file, so refuse anything that could walk paths
[[ "${state}" =~ ^[A-Za-z0-9_-]{16,128}$ ]] || { echo >&2 "ERROR: state must be 16-128 characters of A-Z a-z 0-9 _ -"; exit 1; }

# decodes %XX and +, without interpreting backslash escapes
function url_decode() {
    local data="${1//+/ }"
    data="${data//\\/\\\\}"
    printf '%b' "${data//%/\\x}"
}

# the query string (or fragment) of a pasted URL as one JSON object; later duplicates are ignored
function params_to_json() {
    local q=${1#*\?}
    [[ $1 == *\?* ]] || q=$1
    q=${q%%#*}
    local -a pairs
    local pair key value out='{}'
    IFS='&' read -r -a pairs <<<"${q}"
    for pair in "${pairs[@]}"; do
        key=$(url_decode "${pair%%=*}")
        value=''
        [[ ${pair} == *=* ]] && value=$(url_decode "${pair#*=}")
        [[ ${key} =~ ^(code|state|iss|error|error_description)$ ]] || continue
        out=$(jq -c --arg k "${key}" --arg v "${value}" 'if has($k) then . else . + {($k): $v} end' <<<"${out}")
    done
    printf '%s' "${out}"
}

declare callback=''
if [[ -n "${pasted}" ]]; then
    callback=$(params_to_json "${pasted}")
else
    [[ -z "${dir}" ]] && { echo >&2 "ERROR: no callback dir; set OIDC_BASH_CALLBACK_DIR or pass -D (or use -F)"; usage 1; }
    file="${dir}/${state}.json"
    echo >&2 "waiting up to ${wait_seconds}s for the redirect (${file})"
    declare -i waited=0
    until [[ -s ${file} ]]; do
        ((waited >= wait_seconds)) && { echo >&2 "ERROR: no callback after ${wait_seconds}s; finish with -F"; exit 1; }
        sleep 1
        waited+=1
    done
    callback=$(cat "${file}")
    rm -f "${file}"
fi
readonly callback

[[ "$(jq -r '.state // ""' <<<"${callback}")" == "${state}" ]] ||
    { echo >&2 "ERROR: the callback's state is not this request's"; exit 1; }

if [[ -n "${issuer}" ]]; then
    cb_iss=$(jq -r '.iss // ""' <<<"${callback}")
    if [[ -z "${cb_iss}" ]]; then
        [[ ${lenient} -eq 1 ]] || { echo >&2 "ERROR: the callback has no iss, so the answering authorization server can't be told (RFC 9207); use -L to allow that"; exit 1; }
    elif [[ "${cb_iss}" != "${issuer}" ]]; then
        echo >&2 "ERROR: the callback's iss '${cb_iss}' is not ${issuer}; refusing a mixed-up response"
        exit 1
    fi
fi

if [[ -n "$(jq -r '.error // ""' <<<"${callback}")" ]]; then
    jq -c . <<<"${callback}"
    exit 2
fi

[[ -n "$(jq -r '.code // ""' <<<"${callback}")" ]] || { echo >&2 "ERROR: the callback has no code"; exit 1; }
jq -c '{code, state} + (if .iss then {iss} else {} end)' <<<"${callback}"
