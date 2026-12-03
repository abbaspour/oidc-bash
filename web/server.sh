#!/usr/bin/env bash

##########################################################################################
# Author: Amin Abbaspour
# Date: 2026-06-26
# License: LGPL 2.1 (https://github.com/abbaspour/oidc-bash/blob/main/LICENSE)
#
# server.sh: serves a folder (default web/public) on 127.0.0.1 with lighttpd and web/lighttpd.conf.
# The folder's cgi-bin/ entries run as CGI, and /callback runs cb.sh. It lists no directories,
# hides dotfiles (except .well-known), caps request bodies and CGI time, and logs every request.
#
# This is only the local server. To put it on the internet, run web/tunnel.sh next to it.
##########################################################################################

set -euo pipefail

DIR="${BASH_SOURCE[0]%/*}"
[ "$DIR" = "${BASH_SOURCE[0]}" ] && DIR="."
DIR="$(cd "$DIR" && pwd -P)"
readonly DIR

declare port=1980
declare bind='127.0.0.1'
declare docroot="${DIR}/public"
declare access_log='/dev/stderr'
declare spool_dir=''

function usage() {
    cat <<END >&2
USAGE: $0 [-p port] [-r docroot] [-b bind] [-l logfile] [-S spool_dir] [-h]
        -p port        # TCP port to listen on (default ${port})
        -r docroot     # folder to serve, with any cgi-bin/ under it (default web/public)
        -b bind        # address to listen on (default ${bind})
        -l logfile     # access log (default stderr)
        -S dir         # OAuth callback spool: cb.sh saves each response to <dir>/<state>.json
                       # for callback-wait.sh, instead of showing it
        -h|?           # usage

eg,
     $0 -p 8080
     $0 -r ../my-app/public -S ../my-app/.state/callbacks
END
    exit "$1"
}

while getopts "p:r:b:l:S:h?" opt; do
    case $opt in
    p) port=$OPTARG ;;
    r) docroot=$OPTARG ;;
    b) bind=$OPTARG ;;
    l) access_log=$OPTARG ;;
    S) spool_dir=$OPTARG ;;
    h | ?) usage 0 ;;
    *) usage 1 ;;
    esac
done

command -v lighttpd >/dev/null || { echo >&2 "error: lighttpd not found (brew install lighttpd, or apt install lighttpd)"; exit 3; }
[[ -d "${docroot}" ]] || { echo >&2 "ERROR: docroot not found: ${docroot}"; exit 1; }

# lighttpd.conf reads these; paths are resolved, as lighttpd doesn't follow symlinks
OIDC_BASH_WEB_ROOT="$(cd "${docroot}" && pwd -P)"
OIDC_BASH_WEB_BIND=${bind}
OIDC_BASH_WEB_PORT=${port}
OIDC_BASH_WEB_LOG=${access_log}
OIDC_BASH_WEB_CB="${DIR}/public/cgi-bin/cb.sh"
OIDC_BASH_CALLBACK_DIR=''
if [[ -n "${spool_dir}" ]]; then
    mkdir -p "${spool_dir}"
    OIDC_BASH_CALLBACK_DIR="$(cd "${spool_dir}" && pwd -P)"
fi
: "${HOME:=/}"
export OIDC_BASH_WEB_ROOT OIDC_BASH_WEB_BIND OIDC_BASH_WEB_PORT OIDC_BASH_WEB_LOG OIDC_BASH_WEB_CB OIDC_BASH_CALLBACK_DIR HOME

echo >&2 "Serving ${OIDC_BASH_WEB_ROOT} at http://${bind}:${port}/"
echo >&2 "Callback URL:    http://${bind}:${port}/callback${OIDC_BASH_CALLBACK_DIR:+  (saved to ${OIDC_BASH_CALLBACK_DIR})}"
exec lighttpd -D -f "${DIR}/lighttpd.conf"
