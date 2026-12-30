# OpenID Connect

New here? Do the [Keycloak quick start](../README.md#quick-start-keycloak) first.

## At the IdP

Create a **confidential** client (authorization code flow) and register these URLs. SSO
Diagnostics lists them ready to copy.

|                                 | URL                                                            |
|---------------------------------|----------------------------------------------------------------|
| Redirect URI                    | `https://<opnsense>/api/sso/oidc/callback`                     |
| Post-logout redirect            | `https://<opnsense>/api/sso/oidc/loggedout`                    |
| Back-channel logout             | `https://<opnsense>/api/sso/oidc/backchannel?provider=<name>`  |
| Front-channel logout (Entra ID) | `https://<opnsense>/api/sso/oidc/frontchannel?provider=<name>` |

## Providers

| Provider      | Issuer URL                                        | Groups                                                                  |
|---------------|---------------------------------------------------|-------------------------------------------------------------------------|
| **Keycloak**  | `https://<kc>/realms/<realm>`                     | Add a *Group Membership* mapper named `groups`                          |
| **Authentik** | `https://<authentik>/application/o/<slug>/`       | Add the *Groups* scope                                                  |
| **Entra ID**  | `https://login.microsoftonline.com/<tenant>/v2.0` | `groups` claim. It holds object IDs: map each one, `<object-id>:admins` |
| **Okta**      | `https://<org>.okta.com/oauth2/default`           | `groups` claim on the authorization server, for the `groups` scope      |
| **Google**    | `https://accounts.google.com`                     | None. Turn user creation off and create the accounts by hand            |

Copy the issuer exactly as the discovery document gives it, trailing slash included.

**Nested groups.** The **Groups claim** takes a path: `realm_access.roles` for Keycloak realm
roles, `resource_access.<client-id>.roles` for client roles.

**Entra ID users with more than about 200 groups** arrive with no groups and are refused.
Either:

- tick **Follow Entra ID group overage** and give the app registration the *application*
  permission `GroupMember.Read.All` with admin consent; or
- keep the claim small with app roles or a group filter.

## Require MFA

Set **Required authentication context (acr)** to the value your IdP uses for MFA. The firewall
asks for it, then refuses a login that comes back without it.

**Maximum authentication age** works the same way: a login older than N seconds is refused.

To ask for MFA only for administrator rights, use [step-up
elevation](security.md#step-up-elevation).

## Client authentication

`auto` uses the client secret. To stop sending a shared secret, choose another method:

| Method                                           | Fill in                                                | Register at the IdP                                              |
|--------------------------------------------------|--------------------------------------------------------|------------------------------------------------------------------|
| `client_secret_basic`, `client_secret_post`      | Client secret                                          | -                                                                |
| `client_secret_jwt`                              | Client secret, 32 characters or more                   | -                                                                |
| `private_key_jwt`                                | **Client private key (PEM)** and the signing algorithm | JWKS URL: `https://<opnsense>/api/sso/oidc/jwks?provider=<name>` |
| `tls_client_auth`, `self_signed_tls_client_auth` | **Mutual-TLS** certificate and key                     | The certificate                                                  |

Write the secret's end date in **Client secret expires on** to be
[warned 30 days ahead](diagnostics.md#expiring-credentials).

Not supported: RSA-PSS signatures (`PS256`, `PS384`, `PS512`) and encrypted tokens (JWE). Use
`RS256` or an EC algorithm.

## Hardening

PKCE is on by default; leave it on. The rest is off, and depends on what your IdP supports:

| Option                                   | What it adds                                                                                                            |
|------------------------------------------|-------------------------------------------------------------------------------------------------------------------------|
| **Pushed authorization requests (PAR)**  | The login request goes from the firewall to the IdP, not through the browser. Used on its own when the IdP requires it. |
| **Signed request object (JAR)**          | The IdP can tell the request comes from this firewall, unchanged. Uses the client private key.                          |
| **Request object by reference**          | JAR without PAR: the browser carries only a link. The IdP must reach the firewall over HTTPS.                           |
| **Signed authorization response (JARM)** | The IdP signs its answer. An unsigned one is refused.                                                                   |
| **DPoP-bound access token**              | A stolen code or token is useless without the firewall's key. Nothing to register.                                      |
| **Use form_post response mode**          | Keeps the code out of the URL.                                                                                          |

If you upload the JAR certificate at the IdP instead of using the JWKS URL, leave **Client key
ID** empty.

## Special requests

| Need                                | Field                              | Example                                         |
|-------------------------------------|------------------------------------|-------------------------------------------------|
| A parameter your IdP expects        | **Extra authorization parameters** | `prompt=login`                                  |
| A claim it does not send by default | **Requested claims**               | `{"id_token": {"groups": {"essential": true}}}` |

What the firewall checks on every login: [Security
model](security.md#what-is-checked-on-a-login).
