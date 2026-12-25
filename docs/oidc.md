# OpenID Connect

Reference for the **OpenID Connect** server type. The first steps are in the README
[quick start](../README.md#quick-start); this page holds the options and the reasoning.

## Issuer identity

Copy the exact `issuer` value from the provider's discovery document, including
any trailing slash (Authentik publishes `https://<authentik>/application/o/<slug>/`,
Auth0 `https://<tenant>.auth0.com/`). The slash is removed only when constructing the
`/.well-known/openid-configuration` retrieval URL; the configured value is the issuer
identity recorded for sessions. ID tokens are always checked against the issuer the
discovery document names, exactly.

A configured issuer that differs from the discovered one **only by a trailing slash** is
still accepted, so installs configured before this check became strict keep logging in,
but the system log says so and names the exact value to set:

```text
os-sso oidc: configured issuer 'https://ak/application/o/opnsense' differs from the
discovered 'https://ak/application/o/opnsense/' only by a trailing slash; set the
issuer to exactly 'https://ak/application/o/opnsense/'
```

Any other difference (case, a doubled slash, another host) is refused.

**Upgrading:** nothing breaks. If the provider's issuer ends in a slash and you had
configured it with one, sessions opened before the upgrade were recorded without it, so
a back-channel logout from the IdP will not find them; they still end at their idle or
maximum lifetime, and every login after the upgrade is recorded correctly.

## Client authentication

`auto` picks `client_secret_basic` or `client_secret_post` from the discovery document.
The others must be chosen explicitly - they need key material registered at the IdP
first, so auto-selecting one the moment an IdP advertises it would break every login:

| Method | Needs here | Shared secret |
|---|---|---|
| `client_secret_basic` / `_post` | the client secret | sent on every token request |
| `client_secret_jwt` | the secret, ≥32 chars for HS256 | never leaves the firewall |
| `private_key_jwt` | a client private key (PEM) + algorithm, optional `kid` | none |
| `tls_client_auth` / `self_signed_…` | a client certificate + key (PEM) | none |

A shared secret expires at the IdP (Entra ID: 6 to 24 months) and carries no date of its
own: write the date the IdP showed in **Client secret expires on**, and the firewall warns
from 30 days ahead - [expiring credentials](diagnostics.md#expiring-credentials). A
mutual-TLS certificate is read for its own date.

For `private_key_jwt`, point the IdP's *JWKS URL* at
`https://<opnsense>/api/sso/oidc/jwks?provider=<name>` (listed on the diagnostics page):
it serves the public key derived from the private one and nothing else, so a rollover
needs no copy-paste.

RSA-PSS (`PS256`/`PS384`/`PS512`) is not supported, neither for ID tokens nor for the
client assertion: the JWT library verifies it only with phpseclib, which the plugin does
not ship. An IdP that signs with it has to be switched to `RS256` (or an EC algorithm).
Mutual TLS follows RFC 8705 - an `mtls_endpoint_aliases` token
endpoint is used automatically.

## Hardening options

- **Maximum authentication age** - `max_age`, checked against the returned `auth_time`.
- **Required authentication context** - `acr_values`, checked against the returned `acr`.
  Honouring the request is voluntary per the spec, so checking the answer is the only way
  to actually require the IdP's MFA context.
- **form_post response mode** - keeps the authorization code out of the URL.
- **Pushed authorization requests** (PAR, RFC 9126) - the request goes over the back
  channel and the browser only carries an opaque reference. Used automatically when the
  IdP declares it requires them. When it is on and the IdP publishes no endpoint for it,
  the request goes through the browser and each login logs a warning.
- **Signed request object** (JAR, RFC 9101) - the whole authorization request travels
  as a JWT signed with the client private key (the one private_key_jwt uses), so the IdP
  knows it is untouched and comes from this client. Combines with PAR, which then pushes
  the signed object. Register the key at the IdP through the client JWKS URL from the
  diagnostics page; if you upload the certificate instead, leave **Key ID** empty (or
  set it to the id the IdP shows for it), since the IdP names an uploaded key itself.
  Without PAR, **Request object by reference** puts only a link in the browser URL
  (`request_uri`) and lets the IdP fetch the object from the firewall for two minutes:
  the IdP must reach the firewall over HTTPS it trusts, and some (Keycloak) want the
  **Request object URI** from the diagnostics page registered.
- **Signed authorization response** (JARM) - the IdP returns the code, state and issuer
  in a JWT it signs (`query.jwt`, or `form_post.jwt` with form_post), verified with its
  keys before anything in it is used. Once on, an unsigned response is refused rather
  than read the plain way.
- **DPoP-bound access token** (RFC 9449) - the access token is bound to a key the
  firewall holds, generated when the login starts and dropped at its callback: the
  authorization request names it (`dpop_jkt`), so the code itself is bound and a stolen
  one cannot be redeemed; the token request and the userinfo call carry DPoP proofs, and
  an intercepted token is useless alone. A server nonce (`DPoP-Nonce`) is honoured.
  Nothing to register at the IdP.
- **Extra authorization parameters** - for things like `prompt=login`.
- **Requested claims** - the OIDC `claims` request parameter, as JSON, for an individual
  claim the IdP does not send by default and no scope covers:
  `{"id_token": {"groups": {"essential": true}}}`. Only `id_token` and `userinfo`
  members are accepted. Keycloak honours a requested *value* only for a claim marked
  `essential`.

A **signed userinfo response** (`userinfo_signed_response_alg`) needs nothing configured:
the JWT is verified against the same keys as the ID token, and refused if it is signed
symmetrically or names another issuer or audience. Worth knowing because userinfo is
where groups usually come from, and a response os-sso cannot read is a login that arrives
with none of them - which now says so in the log instead of looking like an IdP that
sends no groups at all.

The **issuer of the authorization response** (RFC 9207) is checked without any setting:
an `iss` the IdP sends back with the code must be the discovered issuer exactly, and when
the IdP declares it always sends one (`authorization_response_iss_parameter_supported`,
as Keycloak does), a response without it is refused. With several providers configured
that closes the mix-up attack, where one IdP's response is passed off as another's.

**Token types** (RFC 8725 explicit typing) are checked where the IdP declares them: an ID
token or a signed userinfo response declaring another kind (`logout+jwt`, `at+jwt`,
`dpop+jwt`, `secevent+jwt`) is refused, and a back-channel logout token may declare only
`logout+jwt` or the generic `JWT`. A token without `typ` is accepted, as most IdPs send.

**Deliberately absent.** **Refresh tokens** would be an offline credential for calls
os-sso never makes; and an **encrypted ID token or userinfo response** (JWE) is a
decryption key to hold for something that already travels inside TLS to a back-channel
endpoint.

## Providers

| Provider | Issuer URL | Groups |
|---|---|---|
| **Keycloak** | `https://<kc>/realms/<realm>` | add a *Group Membership* mapper → `groups` |
| **Authentik** | `https://<authentik>/application/o/<slug>/` | add the *Groups* scope |
| **Entra ID** | `https://login.microsoftonline.com/<tenant>/v2.0` | `groups` claim (object IDs - use an explicit name map) |
| **Okta** | `https://<org>.okta.com/oauth2/default` | a `groups` claim on the authorization server, for the `groups` scope |
| **Google** | `https://accounts.google.com` | none: Google sends no groups, so gate on pre-created accounts |

The form's **Preset** fills these in - see [Configuring](configuration.md).

## Groups claim

The **Groups claim** accepts dot notation for a nested claim, which is where roles usually
live: `realm_access.roles` for Keycloak realm roles, `resource_access.<client-id>.roles`
for its client roles. A claim whose own name contains dots (`urn:oid:…`) is matched whole
first, so both styles work.

**Entra ID group overage.** Past ~200 groups Entra drops `groups` and substitutes a
pointer to Microsoft Graph, so a tenant's most heavily grouped users - usually the
administrators - arrive with no groups and are refused by the required-groups gate.
Tick **Follow Entra ID group overage** to resolve it. The firewall asks Graph on its own
behalf (the user's token is scoped elsewhere and cannot be exchanged), so the app
registration needs the **application** permission `GroupMember.Read.All` with **admin
consent**; only Microsoft's own Graph hosts are ever called. Graph returns object ids, the
same values the ordinary claim carries, so the group map is written the same either side
of the threshold. Rather not grant it? Keep the claim under the limit with application
roles or a group filter.
