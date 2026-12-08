#!/usr/bin/env bash

##########################################################################################
# Author: Amin Abbaspour
# Date: 2026-12-02
# License: LGPL 2.1 (https://github.com/abbaspour/oidc-bash/blob/main/LICENSE)
#
# tunnel.sh: puts a local web server (eg. web/server.sh) on the internet with a Cloudflare tunnel.
#
#   - named:  ./tunnel.sh -H bash.example.com   a tunnel you created (TUNNEL_ID, token file; docs/tunnel.md)
#   - quick:  ./tunnel.sh -Q                    a throwaway *.trycloudflare.com host, no account;
#                                               the hostname changes on every run
#
# cloudflared's own log (connections to the edge, their protocol, errors) goes to stderr; -v makes it
# debug level, -q hides it. Once the tunnel is up, it fetches each -P path through it, then prints
# "public_url=https://host" on stdout, or exits non-zero if they don't answer 200. It runs until
# cloudflared stops or Ctrl-C.
##########################################################################################

set -euo pipefail

DIR="${BASH_SOURCE[0]%/*}"
[ "$DIR" = "${BASH_SOURCE[0]}" ] && DIR="."
readonly DIR

# OIDC_BASH_NO_DOTENV=1 skips the automatic .env (TUNNEL_ID, TUNNEL_HOSTNAME), eg. when another tool calls this script
[[ -z "${OIDC_BASH_NO_DOTENV:-}" && -f "${DIR}/.env" ]] && . "${DIR}/.env"

declare origin='http://127.0.0.1:1980'
declare -i quick=0
declare tunnel_id="${TUNNEL_ID:-}"
declare token_file="${TUNNEL_TOKEN_FILE:-${DIR}/.tunnel-token}"
declare tunnel_host="${TUNNEL_HOSTNAME:-}"
declare -a probe_paths=()
declare -i ready_timeout=60
declare protocol=''
declare -i opt_quiet=0 opt_verbose=0

function usage() {
    cat <<END >&2
USAGE: $0 [-u origin] [-i tunnel_id] [-k token_file] [-H hostname | -Q] [-P path]... [-w seconds] [-p protocol] [-q|-v] [-h]
        -u origin      # the local server (default ${origin})
        -i tunnel_id   # the named tunnel's ID (default TUNNEL_ID from .env or the environment)
        -k file        # file with the tunnel token (default ${token_file})
        -H hostname    # the named tunnel's public hostname (default TUNNEL_HOSTNAME)
        -Q             # a quick tunnel instead: a random *.trycloudflare.com host, no account
        -P path        # must answer 200 through the tunnel (repeatable; without -P, / must answer at all)
        -w seconds     # how long to wait for the tunnel and each path (default ${ready_timeout})
        -p protocol    # to the Cloudflare edge: auto (default), quic (UDP 7844) or http2 (TCP 7844)
        -q             # quiet: don't show cloudflared's log (only on failure)
        -v             # verbose: cloudflared's debug log. It includes request URLs and headers,
                       # so authorization codes and tokens: don't share it
        -h|?           # usage

eg,
     $0 -H agent.example.com -P /cimd.json -P /jwks.json
     $0 -Q -u http://127.0.0.1:8080
     $0 -Q -p http2 -v               # eg. to see whether a network lets the tunnel connect
END
    exit "$1"
}

while getopts "u:i:k:H:QP:w:p:qvh?" opt; do
    case $opt in
    u) origin=${OPTARG%/} ;;
    i) tunnel_id=$OPTARG ;;
    k) token_file=$OPTARG ;;
    H) tunnel_host=$OPTARG ;;
    Q) quick=1 ;;
    P) probe_paths+=("$OPTARG") ;;
    w) ready_timeout=$OPTARG ;;
    p) protocol=$OPTARG ;;
    q) opt_quiet=1 ;;
    v) opt_verbose=1 ;;
    h | ?) usage 0 ;;
    *) usage 1 ;;
    esac
done

[[ -z ${protocol} || ${protocol} =~ ^(auto|quic|http2)$ ]] || { echo >&2 "ERROR: -p must be auto, quic or http2"; exit 1; }
command -v cloudflared >/dev/null || { echo >&2 "error: cloudflared not found (brew install cloudflared)"; exit 3; }
command -v curl >/dev/null || { echo >&2 "error: curl not found"; exit 3; }
if [[ ${quick} -eq 0 ]]; then
    [[ -n "${tunnel_id}" ]] || { echo >&2 "ERROR: no tunnel ID; pass -i or set TUNNEL_ID (or -Q for a quick tunnel)"; exit 1; }
    [[ -n "${tunnel_host}" ]] || { echo >&2 "ERROR: no public hostname; pass -H or set TUNNEL_HOSTNAME"; exit 1; }
    [[ -s "${token_file}" ]] || { echo >&2 "ERROR: tunnel token file missing or empty: ${token_file}"; exit 1; }
fi

# don't expose a dead origin; give a server started alongside a few seconds
for ((i = 0; ; i++)); do
    curl -s -o /dev/null --max-time 1 "${origin}/" && break
    (( i < 20 )) || { echo >&2 "ERROR: nothing answers at ${origin}; start web/server.sh first"; exit 1; }
    sleep 0.25
done

declare -i cf_pid=0
declare cf_log=''
function cleanup() {
    trap - EXIT INT TERM
    [[ ${cf_pid} -gt 0 ]] && kill "${cf_pid}" 2>/dev/null || true
    [[ -n "${cf_log}" ]] && rm -f "${cf_log}"
    return 0
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# cloudflared's last lines, when its log isn't already on screen
function cf_tail() { [[ ${opt_quiet} -eq 1 ]] && tail -n 20 "${cf_log}" >&2; return 0; }
function cf_alive() { kill -0 "${cf_pid}" 2>/dev/null || { echo >&2 "ERROR: cloudflared exited"; cf_tail; exit 1; }; }

# options of the tunnel command, for both kinds
declare -a cf_opts=(--no-autoupdate)
[[ -n ${protocol} ]] && cf_opts+=(--protocol "${protocol}")
[[ ${opt_verbose} -eq 1 ]] && cf_opts+=(--loglevel debug --transport-loglevel debug)
readonly cf_opts

# the log is kept in a file (a quick tunnel's host is read from it) and, unless -q, shown on stderr
cf_log=$(mktemp)
function cf_run() {
    if [[ ${opt_quiet} -eq 1 ]]; then cloudflared "$@" >"${cf_log}" 2>&1 &
    else cloudflared "$@" > >(tee "${cf_log}" >&2) 2>&1 &
    fi
    cf_pid=$!
}
if [[ ${quick} -eq 0 ]]; then
    echo >&2 "Tunnelling https://${tunnel_host} -> ${origin}"
    cf_run tunnel "${cf_opts[@]}" run --url "${origin}" --token-file "${token_file}" "${tunnel_id}"
else
    echo >&2 "Starting a quick tunnel to ${origin} (the hostname changes on every run)"
    cf_run tunnel "${cf_opts[@]}" --url "${origin}"
    for ((i = 0; i < ready_timeout; i++)); do
        cf_alive
        tunnel_host=$(grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' "${cf_log}" | head -1 | sed 's|https://||') || true
        [[ -n "${tunnel_host}" ]] && break
        sleep 1
    done
    [[ -n "${tunnel_host}" ]] || { echo >&2 "ERROR: cloudflared gave no trycloudflare.com URL in ${ready_timeout}s"; cf_tail; exit 1; }
fi

# readiness, from the internet side: each -P path answers 200; without -P, / answers below 500
# (Cloudflare itself answers 5xx while the tunnel isn't connected)
[[ ${#probe_paths[@]} -eq 0 ]] && probe_paths=('/') && declare -r any_answer=1
for p in "${probe_paths[@]}"; do
    url="https://${tunnel_host}${p}"
    code=''
    for ((i = 0; i < ready_timeout; i++)); do
        cf_alive
        code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "${url}" || true)
        [[ ${code} == 200 ]] && break
        [[ -n ${any_answer:-} && ${code} =~ ^[1-4][0-9][0-9]$ ]] && break
        sleep 1
    done
    [[ ${code} == 200 || ( -n ${any_answer:-} && ${code} =~ ^[1-4] ) ]] ||
        { echo >&2 "ERROR: ${url} gave ${code:-no answer} through the tunnel after ${ready_timeout}s"; exit 1; }
    echo >&2 "  ok   ${url} (${code})"
done

echo "public_url=https://${tunnel_host}"
echo >&2 "Public URL:      https://${tunnel_host}  (Ctrl-C to stop)"
wait "${cf_pid}" || true
cf_pid=0
echo >&2 "cloudflared exited"
exit 1
