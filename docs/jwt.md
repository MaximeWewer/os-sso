# JWT forward-auth

For an OPNsense WebGUI behind a proxy that signs users in and adds a **signed JWT** to each
request: oauth2-proxy, Authelia, Authentik forward-auth, Cloudflare Access, Teleport.

## Set it up

1. In **System ▸ Access ▸ Servers ▸ ＋**, choose **JWT forward-auth** and fill:

   | Field                        | Value                                                                        |
   |------------------------------|------------------------------------------------------------------------------|
   | Issuer (iss), Audience (aud) | As in the token. Both are checked.                                           |
   | JWKS URL                     | The proxy's or IdP's keys. A static public key also works, without rotation. |
   | Trusted proxy IPs/CIDRs      | The address that connects to the firewall                                    |
   | JWT header                   | `X-Auth-Request-Jwt` by default; `Authorization` also works                  |

2. Point the proxy at `https://<opnsense>/api/sso/jwt/login?provider=<name>`.

> **Trusted proxies** is what stops anyone else from sending the header. If a second proxy sits
> in front, list that one, and have it remove the header from client requests.

Accepted signatures: `RS256`, `ES256`, `EdDSA` and their longer variants. Not `PS256`.

## Limit replay

A JWT works for whoever holds it until it expires. Choose one:

| Option                             | Use it when                                                                             |
|------------------------------------|-----------------------------------------------------------------------------------------|
| **Maximum token age** (e.g. `300`) | The proxy reuses one token for a whole session (oauth2-proxy), or for Kubernetes tokens |
| **Single-use tokens**              | Every login or CI job gets a new token (GitHub Actions, GitLab)                         |

Set one of them on any server that [trades tokens for API keys](api.md). SSO Diagnostics lists
the servers that have neither.

## When the login button fails

Some proxies add the token only to the request they make themselves. The button on the login
page then arrives without one. Tick **Hide login button**; the login URL keeps working.

## Clock

`exp` and `nbf` are enforced. **Clock skew tolerance** is 60 s by default and 300 s at most.
