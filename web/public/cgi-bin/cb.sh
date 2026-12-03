#!/usr/bin/env bash

##########################################################################################
# Author: Amin Abbaspour
# Date: 2026-06-26
# License: LGPL 2.1 (https://github.com/abbaspour/oidc-bash/blob/main/LICENSE)
#
# cb.sh: CGI callback handler for OAuth2/OIDC redirect_uri.
# Parses QUERY_STRING (GET) or stdin (POST form), renders an HTML key-value table,
# and embeds hash.js so fragment (#) parameters are also displayed client-side.
# Run via: web/server.sh
#
# Spool mode: with OIDC_BASH_CALLBACK_DIR set (web/server.sh -S dir), the authorization response
# (code, state, iss, error, error_description) is also saved to <dir>/<state>.json, where
# callback-wait.sh picks it up, and the browser gets a short "return to the terminal" page instead
# of the parameter table. cb.sh judges nothing: callback-wait.sh checks state and iss.
##########################################################################################

set -uo pipefail

readonly MAX_PARAMS_LEN=65536   # cap processed query/body size to bound CPU/memory on oversized requests

# Decodes only genuine %XX triples. Pre-doubling any literal backslash already present in
# the input stops printf %b from reinterpreting attacker-supplied \n, \e, \cX, etc. as escapes.
url_decode() {
    local data="${1//+/ }"
    data="${data//\\/\\\\}"
    printf '%b' "${data//%/\\x}"
}

html_escape() {
    local s=$1
    s=${s//&/&amp;}
    s=${s//</&lt;}
    s=${s//>/&gt;}
    s=${s//\"/&quot;}
    printf '%s' "$s"
}

# Strips control characters so attacker-influenced values can't forge extra log lines
# or inject terminal escape sequences when this log is viewed/tailed.
sanitize_log() {
    printf '%s' "$1" | tr -d '[:cntrl:]'
}

method="${REQUEST_METHOD:-GET}"
query="${QUERY_STRING:-}"

req_body=''
if [[ "$method" == "POST" && "${CONTENT_TYPE:-}" == application/x-www-form-urlencoded* ]]; then
    content_length="${CONTENT_LENGTH:-0}"
    if [[ "$content_length" =~ ^[0-9]+$ && "$content_length" -gt 0 ]]; then
        read_len=$content_length
        (( read_len > MAX_PARAMS_LEN )) && read_len=$MAX_PARAMS_LEN
        IFS= read -r -N "$read_len" req_body || true
    fi
fi

params="$query"
source_label='query'
if [[ "$method" == "POST" && -n "$req_body" ]]; then
    params="$req_body"
    source_label='form'
fi
[[ ${#params} -gt $MAX_PARAMS_LEN ]] && params="${params:0:$MAX_PARAMS_LEN}"

echo >&2 "[$(date '+%Y-%m-%d %H:%M:%S')] ${method} /cgi-bin/cb.sh${query:+?${query}}"

html_rows=''
declare -A received=()
if [[ -n "$params" ]]; then
    declare -a pairs
    IFS='&' read -ra pairs <<< "$params"
    for pair in "${pairs[@]}"; do
        key="${pair%%=*}"
        value=''
        [[ "$pair" == *=* ]] && value="${pair#*=}"
        key=$(url_decode "$key")
        value=$(url_decode "$value")
        [[ -n "$key" ]] && received["$key"]="$value"
        if [[ -n "${OIDC_BASH_CALLBACK_DIR:-}" ]]; then
            # spool mode: the log may be a shared file, so it doesn't get the authorization code
            printf >&2 '  %s\n' "$(sanitize_log "$key")"
        else
            printf >&2 '  %s = %s\n' "$(sanitize_log "$key")" "$(sanitize_log "$value")"
        fi
        html_rows+="<tr><td><b>$(html_escape "$key")</b></td><td><code>$(html_escape "$value")</code> <button type=\"button\" class=\"copy-btn\" title=\"Copy to clipboard\" aria-label=\"Copy to clipboard\">📋</button> <button type=\"button\" class=\"copy-export-btn\" title=\"Copy as bash export command\" aria-label=\"Copy as bash export command\">📋\$</button></td></tr>"
    done
else
    echo >&2 "  (no ${source_label} parameters)"
    html_rows="<tr><td colspan=\"2\"><i>(no ${source_label} parameters)</i></td></tr>"
fi

# --- spool mode: save the authorization response for callback-wait.sh ---
if [[ -n "${OIDC_BASH_CALLBACK_DIR:-}" ]]; then
    spool_page() {
        printf 'Status: %s\r\nContent-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\n\r\n' "$1"
        printf '<!doctype html><meta charset="utf-8"><title>%s</title><body style="font-family:system-ui;margin:3em"><h1>%s</h1><p>%s</p></body>\n' "$2" "$2" "$3"
    }
    cb_state=$(printf '%s' "${received[state]:-}" | tr -d '[:cntrl:]')
    # the state names the file, so it has to look like one callback-wait.sh was given: an ID, nothing that walks paths
    if [[ ! "$cb_state" =~ ^[A-Za-z0-9_-]{16,128}$ ]]; then
        spool_page '400 Bad Request' 'Sign-in failed' 'The response has no valid state, so it is not one this client started.'
        exit 0
    fi
    command -v jq >/dev/null || { spool_page '500 Internal Server Error' 'Sign-in failed' 'jq is not installed.'; exit 0; }
    umask 077
    mkdir -p "$OIDC_BASH_CALLBACK_DIR"
    jq -n \
        --arg code "$(printf '%s' "${received[code]:-}" | tr -d '[:cntrl:]')" \
        --arg state "$cb_state" \
        --arg iss "$(printf '%s' "${received[iss]:-}" | tr -d '[:cntrl:]')" \
        --arg error "$(printf '%s' "${received[error]:-}" | tr -d '[:cntrl:]')" \
        --arg error_description "$(printf '%s' "${received[error_description]:-}" | tr -d '[:cntrl:]')" \
        --arg received_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
        '{code: $code, state: $state, iss: $iss, error: $error, error_description: $error_description, received_at: $received_at}
         | with_entries(select(.value != ""))' >"${OIDC_BASH_CALLBACK_DIR}/${cb_state}.json.tmp" &&
        mv "${OIDC_BASH_CALLBACK_DIR}/${cb_state}.json.tmp" "${OIDC_BASH_CALLBACK_DIR}/${cb_state}.json"
    echo >&2 "callback: saved the authorization response for state ${cb_state:0:8}..."
    if [[ -n "${received[error]:-}" ]]; then
        spool_page '200 OK' "Sign-in did not complete" "The server answered: $(html_escape "$(printf '%s' "${received[error]}" | tr -d '[:cntrl:]')"). You can close this tab and go back to the terminal."
    else
        spool_page '200 OK' 'Signed in' 'You can close this tab and go back to the terminal.'
    fi
    exit 0
fi


printf 'Content-Type: text/html; charset=utf-8\nCache-Control: no-store\nX-Frame-Options: DENY\n\n'
cat <<HTML
<!doctype html>
<html><head><meta charset="utf-8"><title>OIDC Callback</title>
<style>body{font-family:sans-serif;max-width:900px;margin:2em auto;padding:0 1em}
table{border-collapse:collapse;width:100%}
td{border:1px solid #ccc;padding:6px 10px;vertical-align:top}
code{word-break:break-all}
.copy-btn,.copy-export-btn{border:none;background:none;cursor:pointer;font-size:0.9em;padding:0 4px;vertical-align:middle}
.copy-btn:hover,.copy-export-btn:hover{opacity:0.7}</style></head>
<body><h1>OIDC Callback</h1>
<table>${html_rows}</table>
<script src="/js/jwt.js"></script>
<script src="/js/copy.js"></script>
<script src="/js/hash.js"></script>
<script src="/js/saml.js"></script>
</body></html>
HTML
