# JWT forward-auth

For OPNsense behind a trusted identity-aware proxy that authenticates users and forwards a
**signed JWT in a header** (oauth2-proxy, Authelia, Authentik forward-auth, Cloudflare
Access).

1. Fill **Issuer** and **Audience** (both checked), and the **JWKS URL** (preferred -
   supports key rotation) or a static PEM public key.
2. Set **Trusted proxy IPs/CIDRs** - *required*. The JWT header is only accepted when the
   request comes from these source IPs (the proxy), which is what prevents anyone else
   from forging it. The match is on the **direct TCP peer** (`REMOTE_ADDR`), never a
   forwardable header - list the IP that actually connects to the firewall. If another
   reverse proxy fronts the WebGUI, that proxy's IP goes here and it must strip the JWT
   header from untrusted clients.
3. Point the proxy at `https://<opnsense>/api/sso/jwt/login?provider=<name>` and have it
   inject the token in the configured header (default `X-Auth-Request-Jwt`, or
   `Authorization`, with or without `Bearer `). Only that header is read: a token in
   `Authorization` is ignored unless `Authorization` is the configured header, so a
   route where the proxy does not inject its header cannot be logged into with a token
   the client brought itself.

Only asymmetric algorithms (`RS256`/`ES256`/`EdDSA`/…) are accepted - RSA-PSS (`PS256`)
is not, as nothing shipped with the plugin can verify it; `exp`/`nbf` are enforced,
with the **Clock skew tolerance** (default 60 s, at most 300 s) for a proxy whose clock
drifts from the firewall's.

## Proxies that start the login themselves

The login page shows a button for the provider, which works when the proxy fronts every
request: the click goes through it and picks up the header. Some setups only inject the
header on the one request the proxy makes itself - for example an application that opens
the firewall's WebGUI for an already authenticated user. There a click on the button
arrives without a token and fails, and the button shows on the LAN login page as well.
Tick **Hide login button** to keep the provider off the login page; the login endpoint
keeps working.

## Bounding the replay window

A signed JWT is a bearer credential - whoever holds the bytes is the user until it
expires. Both controls are off by default because they depend on how your proxy issues
tokens:

- **Maximum token age** - refuse tokens whose `iat` is older than N seconds, no matter
  what `exp` says.
- **Single-use tokens** - accept each token once (keyed on `jti` when present). Only if
  the proxy mints a fresh token per login; if it reuses one token for the whole session
  (the usual oauth2-proxy setup), the second login would be refused.

Set at least one of them on a server with **API token exchange**. That endpoint takes a
token from any address, so a stolen one can be traded for an API key until it expires.
**Single-use tokens** suits a CI that mints a token per job (GitHub Actions, GitLab); a
Kubernetes service account token is reused for its whole life, so bound its age instead.
*SSO Diagnostics* lists the servers that have neither.

## Token types

A token that declares another kind in its `typ` header (RFC 8725 explicit typing) is
refused, whatever it carries: a back-channel logout token (`logout+jwt`), a DPoP proof
(`dpop+jwt`) or a security event (`secevent+jwt`) is not a login. An access token
(`at+jwt`) is accepted - that is what proxies such as oauth2-proxy forward - and so is a
token with no `typ` or the generic `JWT`.
