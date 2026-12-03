.DEFAULT_GOAL := server

PORT ?= 1980
# extra tunnel.sh options, eg. TUNNEL_FLAGS="-p http2 -v" to watch the edge connections in detail
TUNNEL_FLAGS ?=

.PHONY: server tunnel quick up up-quick

# the local server only: http://127.0.0.1:$(PORT)/
server:
	./server.sh -p $(PORT)

# a tunnel to the server on $(PORT): named (TUNNEL_ID, TUNNEL_HOSTNAME from .env, .tunnel-token)
tunnel:
	./tunnel.sh -u http://127.0.0.1:$(PORT) $(TUNNEL_FLAGS)

# or quick: a throwaway *.trycloudflare.com host, no account needed
quick:
	./tunnel.sh -u http://127.0.0.1:$(PORT) -Q $(TUNNEL_FLAGS)

# the server and a tunnel together; Ctrl-C stops both
up:
	$(MAKE) -j2 server tunnel

up-quick:
	$(MAKE) -j2 server quick
