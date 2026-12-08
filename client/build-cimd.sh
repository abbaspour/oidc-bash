#!/usr/bin/env bash

##########################################################################################
# Author: Amin Abbaspour
# Date: 2026-12-01
# License: LGPL 2.1 (https://github.com/abbaspour/oidc-bash/blob/main/LICENSE)
#
# build-cimd.sh: writes an OAuth Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-
# document). The client_id is the HTTPS URL the document is served from, so jwks_uri and
# redirect_uris are on the same host and everything derives from one base URL (the tunnel).
# Serve the output at <base_url>/cimd.json and the JWKS (ca/build-jwks.sh) at <base_url>/jwks.json.
##########################################################################################

set -euo pipefail

command -v jq >/dev/null || { echo >&2 "error: jq not found"; exit 3; }

declare client_name='oidc-bash'
declare grants='authorization_code,refresh_token'
declare auth_method='private_key_jwt'
declare cimd_path='/cimd.json'
declare jwks_path='/jwks.json'
declare base_url=''
declare output=''
declare scope=''
declare client_uri=''
declare -a redirects=()

function usage() {
    cat <<END >&2
USAGE: $0 -b base_url [-n name] [-o output] [-g grants] [-m auth_method] [-r redirect_uri]... [-s scope] [-U client_uri] [-C path] [-J path] [-h|?]
        -b base_url    # public HTTPS base URL, eg. the Cloudflare tunnel host
        -n name        # client_name (default ${client_name})
        -o output      # output file (default stdout)
        -g grants      # comma separated grant_types (default ${grants}).
                       # add urn:ietf:params:oauth:grant-type:jwt-bearer for XAA / ID-JAG
        -m method      # token_endpoint_auth_method (default ${auth_method}); "none" for a public client
        -r uri         # redirect_uri (repeatable; default <base_url>/callback)
        -s scope       # space separated scope the client may request
        -U uri         # client_uri (a home page for the client)
        -C path        # path the document is served at; its client_id is <base_url><path> (default ${cimd_path})
        -J path        # path of the JWKS (default ${jwks_path}); omitted from the document when -m none
        -h|?           # usage

eg,
     $0 -b https://agent.example.dev -n my-agent -o web/public/cimd.json
     $0 -b https://agent.example.dev -g authorization_code,refresh_token,urn:ietf:params:oauth:grant-type:jwt-bearer
END
    exit "$1"
}

while getopts "b:n:o:g:m:r:s:U:C:J:h?" opt; do
    case ${opt} in
    b) base_url=${OPTARG} ;;
    n) client_name=${OPTARG} ;;
    o) output=${OPTARG} ;;
    g) grants=${OPTARG} ;;
    m) auth_method=${OPTARG} ;;
    r) redirects+=("${OPTARG}") ;;
    s) scope=${OPTARG} ;;
    U) client_uri=${OPTARG} ;;
    C) cimd_path=${OPTARG} ;;
    J) jwks_path=${OPTARG} ;;
    h | ?) usage 0 ;;
    *) usage 1 ;;
    esac
done

[[ -z "${base_url}" ]] && { echo >&2 "ERROR: base_url undefined"; usage 1; }
base_url=${base_url%/}
# the client_id is fetched by the authorization server, so it has to be HTTPS (no loopback, no query)
# https, or plain http to a loopback host for local testing against a server on this machine
[[ ${base_url} == https://* || ${base_url} =~ ^http://(localhost|127\.0\.0\.1)(:[0-9]+)?$ ]] ||
    { echo >&2 "ERROR: base_url must be an https:// URL (or http://localhost for local testing): ${base_url}"; exit 1; }
[[ ${cimd_path} == /* && ${jwks_path} == /* ]] || { echo >&2 "ERROR: -C and -J must start with /"; exit 1; }
[[ ${#redirects[@]} -eq 0 ]] && redirects=("${base_url}/callback")

declare -a grant_list
IFS=',' read -r -a grant_list <<<"${grants}"
grants_json=$(printf '%s\n' "${grant_list[@]}" | jq -R . | jq -sc .)
redirects_json=$(printf '%s\n' "${redirects[@]}" | jq -R . | jq -sc .)

doc=$(jq -n \
    --arg client_id "${base_url}${cimd_path}" \
    --arg client_name "${client_name}" \
    --arg jwks_uri "${base_url}${jwks_path}" \
    --arg auth_method "${auth_method}" \
    --arg scope "${scope}" \
    --arg client_uri "${client_uri}" \
    --argjson redirect_uris "${redirects_json}" \
    --argjson grant_types "${grants_json}" \
    '{client_id: $client_id, client_name: $client_name}
     + (if $client_uri != "" then {client_uri: $client_uri} else {} end)
     + {redirect_uris: $redirect_uris, grant_types: $grant_types, response_types: ["code"],
        token_endpoint_auth_method: $auth_method, application_type: "web"}
     + (if $auth_method == "none" then {} else {jwks_uri: $jwks_uri} end)
     + (if $scope != "" then {scope: $scope} else {} end)')

if [[ -n "${output}" ]]; then
    printf '%s\n' "${doc}" >"${output}"
    echo >&2 "wrote ${output} (client_id ${base_url}${cimd_path})"
else
    printf '%s\n' "${doc}"
fi
