# OIDC Bash
Bash script collection acting as OAuth2/OIDC Relying Party (RP).

# Design
Main purpose is education, hence, simplicity values over code reuse in this repo. 
For example `/token` endpoint is an overloaded endpoint that does many things. 
There are multiple scripts in this repo that communicate with token endpoint but for different flows.
You'll see some code duplicate all authenticating against token endpoint however each script does a certain flow.

# Supported Standards
## OAuth 2 Family
- [The OAuth 2.0 Authorization Framework - RFC-6749](https://datatracker.ietf.org/doc/html/rfc6749)
- [The OAuth 2.1 Authorization Framework](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/)
- [Proof Key for Code Exchange by OAuth Public Clients - RFC-7636](https://datatracker.ietf.org/doc/html/rfc7636)
- [OAuth 2.0 Device Authorization Grant - RFC-8628](https://datatracker.ietf.org/doc/html/rfc8628)
- [OAuth 2.0 Pushed Authorization Requests (PAR) - RFC-9126](https://datatracker.ietf.org/doc/html/rfc9126)
- [OAuth 2.0 JWT-Secured Authorization Request (JAR) - RFC-9101](https://datatracker.ietf.org/doc/html/rfc9101) 
- [OAuth 2.0 Demonstrating Proof-of-Possession at the Application Layer (DPoP) - RFC-9449](https://datatracker.ietf.org/doc/html/rfc9449)
- [OAuth 2.0 Token Exchange - RFC-8693](https://datatracker.ietf.org/doc/html/rfc8693)
- [OAuth 2.0 JSON Web Token (JWT) Profile for Client Authentication and Authorization Grants - RFC-7523](https://datatracker.ietf.org/doc/html/rfc7523)
- [OAuth 2.0 for First-Party Applications](https://datatracker.ietf.org/doc/draft-ietf-oauth-first-party-apps/) - as Auth0's vendor-specific `/e/authorize`, see [docs/e-authorize.md](./docs/e-authorize.md)
- [Identity Assertion JWT Authorization Grant (ID-JAG)](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/)

## OIDC Family
- [OpenID Connect Core 1.0](https://openid.net/specs/openid-connect-core-1_0.html)
- [CIBA - Core 1.0](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html)

# Scripts

| Script                                                 | Description                                                                                                                    |
|--------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------|
| [`authorize.sh`](./authorize.sh)                       | Initiates the Authorization Code flow by building an `/authorize` URL (supports PKCE, PAR, JAR, RFC 8707 `-q resource`; `-k`/`-K`/`-Y` sign a private key JWT for PAR and CIBA) and opening it in the browser. |
| [`code-exchange.sh`](./code-exchange.sh)               | Exchanges an authorization code for tokens at the `/token` endpoint (supports PKCE, DPoP, private key JWT, Device Code, CIBA, RFC 8707 `-R resource`); `-u ''` omits `redirect_uri`. |
| [`client-credentials.sh`](./client-credentials.sh)     | Performs the Client Credentials grant for machine-to-machine access tokens (supports client secret, private key JWT, mTLS).    |
| [`device-flow.sh`](./device-flow.sh)                   | Initiates the OAuth 2.0 Device Authorization Grant (RFC 8628) and returns a user code and verification URI (supports private key JWT and RFC 8707 `-R resource`). |
| [`refresh.sh`](./refresh.sh)                           | Uses a refresh token to obtain a new access token (supports DPoP, private key JWT, scope/audience downscoping and RFC 8707 `-R resource`). |
| [`resource-owner.sh`](./resource-owner.sh)             | Performs the Resource Owner Password Credentials grant (legacy ROPG flow).                                                     |
| [`token-exchange.sh`](./token-exchange.sh)             | Performs OAuth 2.0 Token Exchange (RFC 8693) to swap one token for another.                                                    |
| [`revoke-refresh-token.sh`](./revoke-refresh-token.sh) | Revokes a refresh token via the `/oauth/revoke` endpoint (supports private key JWT); exits non-zero unless HTTP 2xx. |
| [`logout.sh`](./logout.sh)                             | Performs RP-Initiated Logout via `/oidc/logout` (or federated/SAML logout variants).                                           |
| [`web/server.sh`](./web/server.sh)                     | Serves a folder (`-r`, default `web/public`) on 127.0.0.1 with [lighttpd](https://www.lighttpd.net/) and the static [`web/lighttpd.conf`](./web/lighttpd.conf): CGI from `cgi-bin/`, `/callback` runs `cb.sh`; `-S dir` spools OAuth callbacks for `callback-wait.sh`. |
| [`web/tunnel.sh`](./web/tunnel.sh)                     | Puts a local server on the internet with a named (`-H host`) or quick (`-Q`, `*.trycloudflare.com`) Cloudflare tunnel, checks the `-P` paths through it and prints `public_url=`. See [docs/tunnel.md](./docs/tunnel.md). |
| [`callback-wait.sh`](./callback-wait.sh)               | Waits for the redirect `cb.sh` saved in spool mode (or takes a pasted URL `-F`), checks `state` and the RFC 9207 `iss`, prints `{code,state,iss}`. |
| [`jwt/sign.sh`](./jwt/sign.sh)                         | Signs a compact JWS from any header and payload JSON (ES256, ES384, RS256/384/512, PS256/384/512).                              |
| [`jwt/jwk.sh`](./jwt/jwk.sh)                           | Prints the public JWK of an EC or RSA PEM key, or its RFC 7638 thumbprint (`-t`), optionally as `kid` (`-K`).                   |
| [`ca/build-jwks.sh`](./ca/build-jwks.sh)               | Builds a `jwks.json` from private key PEMs; `-T` uses the RFC 7638 thumbprint as `kid`, in bash only, without node.            |
| [`client/build-cimd.sh`](./client/build-cimd.sh)       | Writes an OAuth Client ID Metadata Document (`client_id` is the URL it is served from) from a base URL.                         |
| [`anonymous-token.sh`](./anonymous-token.sh)           | Requests an anonymous session and access token from `/anonymous/token` (supports metadata, renewal, and a curl cookie jar).    |
| [`anonymous-logout.sh`](./anonymous-logout.sh)         | Ends an anonymous session at `/anonymous/logout` and removes the `auth0_anon` cookie from the curl cookie jar.                 |
| [`e-authorize.sh`](./e-authorize.sh)                   | Auth0 Embedded Authorize (`/e/authorize`, First-Party Apps): interactive or single-step email OTP + MFA, returns an authorization code (`-T` exchanges it). |


# Environment
Scripts load `.env` from the repo folder automatically; `-e file` loads another one. Set `OIDC_BASH_NO_DOTENV=1`
to skip the automatic `.env`, for example when another tool calls these scripts and passes everything it needs as flags.

When a private key JWT key (`-K`) is given, scripts authenticate with it only, and don't also send a `CLIENT_SECRET`
from `.env` (RFC 6749 2.3).

Scripts need bash 4+ (`mapfile`, `${var^^}`). macOS ships bash 3.2, so install a newer one with `brew install bash`
and make sure it comes first on `PATH`. `web/server.sh` needs lighttpd 1.4.60+ (`brew install lighttpd` or
`apt install lighttpd`), and `web/tunnel.sh` needs `cloudflared`.

# Check
```bash
shellcheck --shell bash --exclude=SC2155 --severity=warning *.sh
```