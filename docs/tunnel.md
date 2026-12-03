# Cloudflare Tunnel Setup

## Step 1 -  Setup in Cloudflare Dashboard
Go to Cloudflare Dash > Networking > Tunnels > + Create Tunnel

## Step 2 - Populate Env Variable

Edit `.env` file in `web/` folder with tunnel's ID and hostname

```properties
TUNNEL_ID=xxxx
TUNNEL_HOSTNAME=xxx
```

## Step 3 - Populate Tunnel Token

Edit `.tunnel-token` file in `web/` folder with tunnel's token.

```properties
eyJhIjoiODxxxxFeCJ9
```

## Step 4 - Run server and tunnel

```shell
cd web
make up              # make -j2 server tunnel: both, Ctrl-C stops both
```

or each in its own terminal:

```shell
make server          # ./server.sh: lighttpd on http://127.0.0.1:1980/
make tunnel          # ./tunnel.sh: cloudflared to it
```

`server.sh` is only the local server: lighttpd with [`web/lighttpd.conf`](../web/lighttpd.conf), which takes its paths and
port from environment variables that `server.sh` sets. `tunnel.sh` waits for the local server to answer, starts
`cloudflared`, then fetches each `-P` path (eg. `-P /cimd.json -P /jwks.json`) through the tunnel. It prints
`public_url=https://$TUNNEL_HOSTNAME` on stdout when they answer 200, and exits non-zero when they don't.

To serve another folder, and keep OAuth callbacks for `callback-wait.sh`:

```shell
web/server.sh -r ../my-app/public -S ../my-app/.state/callbacks &
web/tunnel.sh -H agent.example.com -P /cimd.json
```

### Quick tunnel (no account)

```shell
make -C web up-quick     # or: web/tunnel.sh -Q, next to a running server
```

This serves on a random `*.trycloudflare.com` host that changes on every run. That is fine for a one-off
test, but a client whose `client_id` is a URL on that host gets a new identity each time.
`tunnel.sh` shows cloudflared's log on stderr (`-q` hides it). If the tunnel doesn't come up, look for
`Registered tunnel connection ... protocol=` (it works) or `TLS handshake with edge error` and the
"CONNECTIVITY PRE-CHECKS" table (it's blocked): the tunnel needs outbound port 7844, UDP for QUIC or TCP
for HTTP/2, and doesn't go through an HTTP proxy. `-p http2` forces TCP; `-v` adds cloudflared's debug log,
which includes request URLs and headers (authorization codes, tokens), so don't share it.
Cloudflare rate-limits quick tunnel creation: `status 429` from cloudflared means wait a while and retry.

# Screenshot
![Cloudflare Tunnel Running](./images/cf-tunnel.png)