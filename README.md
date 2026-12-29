# os-sso - Single Sign-On (SSO) and SCIM provisioning for OPNsense

Add **OpenID Connect**, **SAML 2.0** and **JWT forward-auth** as authentication types in
OPNsense, for the **WebGUI**, the **Captive Portal** and **OpenVPN**. The firewall is a
pure consumer (Relying Party / Service Provider): your users sign in at your existing
Identity Provider, and MFA and passkeys stay there - nothing to re-implement on the
firewall. IdP groups drive OPNsense privileges, **SCIM 2.0** takes account lifecycle from
the same IdP, and the local password (+ native TOTP) always stays available as a
break-glass path.

**[Documentation](docs/)** - [install](docs/install.md) ·
[configuration](docs/configuration.md) · [OIDC](docs/oidc.md) · [SAML](docs/saml.md) ·
[JWT](docs/jwt.md) · [portal & VPN](docs/services.md) · [SCIM](docs/scim.md) ·
[high availability](docs/high-availability.md) · [security](docs/security.md)

## Features

- **OpenID Connect** - discovery, PKCE, pushed authorization requests, signed request
  objects (JAR, by value or by reference) and signed responses (JARM), DPoP-bound codes
  and access tokens, requested claims,
  JWKS rotation, and client authentication beyond the shared secret: `client_secret_jwt`,
  `private_key_jwt` or mutual TLS. The response issuer (RFC 9207) and token types
  (RFC 8725) are checked. Keycloak, Authentik, Entra ID, Zitadel, … → [docs](docs/oidc.md)
- **SAML 2.0** - signed (RSA-SHA256; SHA-1 refused) and optionally encrypted assertions,
  metadata import and generation (optionally signed, for federations), signed
  AuthnRequests, Single Logout over either binding. → [docs](docs/saml.md)
- **JWT forward-auth** - trust a signed JWT from a reverse proxy in front of OPNsense
  (oauth2-proxy, Authelia, Authentik forward-auth, Cloudflare Access). → [docs](docs/jwt.md)
- **Three doors** - a login button per provider on the WebGUI page, the same on the
  captive portal, and OpenVPN login through the browser (deferred web-auth /
  `WEB_AUTH`) - or, for a client with no browser, with a device code approved on another
  device (RFC 8628). → [docs](docs/services.md)
- **Portal time by group** - a portal session lasts what the user's IdP groups allow, and
  only during the hours and days they allow. → [docs](docs/services.md#time-and-access-hours)
- **Scoped per service** - a provider says which of the WebGUI, the portal and the VPN it
  serves, so one added for guest wifi is not also a door into the firewall.
- **MFA actually required** - the authentication context (`acr`) and re-authentication age
  (`max_age` / `ForceAuthn`) are *enforced* on the way back, not merely requested.
- **Step-up elevation** - sensitive groups are granted only after a fresh MFA login, and
  taken back after a few minutes. → [docs](docs/security.md#step-up-elevation)
- **Revalidation with the IdP** - open OIDC sessions are checked against the IdP's refresh
  token, so a user disabled there loses the firewall within minutes even without SCIM.
  → [docs](docs/security.md#revalidation-with-the-idp-oidc)
- **Group mapping** - IdP groups become OPNsense group membership; privileges are resolved
  by the normal ACL. Reads nested claims (`resource_access.<client>.roles`) and follows
  Entra's group-overage pointer. An administrator can link an account to an IdP subject by
  hand. → [docs](docs/security.md#account-binding)
- **API keys for workloads** - a CI job or a service account trades its platform's signed
  token (GitHub Actions, Kubernetes, …) for an OPNsense API key that lives a few minutes,
  instead of a long-lived secret. → [docs](docs/services.md#api-access)
- **Single Logout** - a revocation from any side (back-channel or front-channel logout -
  the only kind Entra ID offers -, SLO, SCIM, an administrator) ends the WebGUI session,
  disconnects the portal client and drops the VPN tunnel. → [docs](docs/security.md#revocation-reaches-all-three-doors)
- **SCIM 2.0 provisioning** - the IdP pushes account lifecycle, so a revoked user is
  disabled when the directory says so, not at their next login attempt. Groups the
  directory pushes can be created on demand, with no privilege. → [docs](docs/scim.md)
- **Audit log and dashboard** - every login, refusal, revocation, elevation and API key in
  one structured log, and a dashboard widget for open sessions and recent alerts. Presets
  fill the form for Keycloak, Authentik, Entra ID, Google and Okta.
  → [docs](docs/diagnostics.md#audit-log)
- **Sign in with an e-mail address** - with several IdPs, one e-mail box on the WebGUI and
  portal sign-in pages routes the address's domain to its provider, and hands it to an
  OIDC IdP as `login_hint`. → [docs](docs/services.md#sign-in-with-an-e-mail-address)
- **Expiring credentials** - certificates and client secrets that end within a month are
  shown on the dashboard and SSO Diagnostics and logged once a day, before logins stop.
  → [docs](docs/diagnostics.md#expiring-credentials)
- **IdP outages noticed** - every ten minutes the firewall checks that each IdP still
  answers. One that stops answering, and its return, are logged before anybody needs to
  sign in. → [docs](docs/diagnostics.md#idp-reachability)
- **Unused accounts disabled** - without SCIM, accounts a provider created that nobody
  has signed in to for N days are disabled, and come back at the next allowed login.
  → [docs](docs/security.md#unused-accounts)
- **Servers through the API** - add, change and remove SSO servers from Ansible or
  Terraform through `/api/sso/servers`, with the page's checks and secrets never read
  back. → [docs](docs/configuration.md#through-the-api)
- **HA configuration sync** - exposes the plugin's profiles to OPNsense XMLRPC sync and
  reconfigures OpenVPN on the backup. Account changes (SCIM, deprovisioning, elevation,
  API keys) are pushed to the backup as they happen, so a failover cannot bring back an
  account the IdP revoked. → [docs](docs/high-availability.md)

## Screenshots

| Authentication servers | Server configuration | SCIM provisioning |
|---|---|---|
| ![Authentication servers](assets/servers.png) | ![Server configuration](assets/server_config.png) | ![SCIM settings](assets/scim_settings.png) |

| WebGUI login | Captive Portal login | OpenVPN web-auth settings |
|---|---|---|
| ![WebGUI login form](assets/login_form.png) | ![Captive portal login page](assets/cp_portal.png) | ![OpenVPN web-auth settings](assets/vpn_settings.png) |

| SSO diagnostics |
|---|
| ![SSO diagnostics](assets/sso_diagnostics.png) |

## Install

Needs **OPNsense 25.7 or newer**. Each release ships one package per FreeBSD ABI - check
yours with `pkg config ABI`, download the match from the [Releases](../../releases) page,
and install it:

```sh
pkg add os-sso-devel-*-FreeBSD-14.pkg   # pick the file matching your ABI
```

On OPNsense 26.7, update the firewall before installing: the `pkg` it was first released with
crashes on the package ([details](docs/install.md#from-a-release)).

Reload the WebGUI (or reboot). The new server types appear under
**System ▸ Access ▸ Servers**. Full requirements and a source build:
[docs/install.md](docs/install.md).

## Quick start

**System ▸ Access ▸ Servers ▸ ＋ Add**, pick the **Type**, and fill the **Base URL** of the
firewall - every URL handed to the IdP is built from it. The form shows the exact
redirect/ACS URL to register at the other end.

- **OpenID Connect** - create a *confidential* client with redirect URL
  `https://<opnsense>/api/sso/oidc/callback`, then fill **Issuer URL** + **Client
  ID/Secret**. Discovery and keys are fetched from
  `<issuer>/.well-known/openid-configuration`. Keep **PKCE** on; scopes
  `openid email profile`, plus a groups scope if you map groups.
- **SAML 2.0** - set the **IdP metadata URL** and leave the rest empty (endpoints and the
  signing certificate are read from it and refreshed on their own), then give your IdP the
  SP URLs shown in the form. The assertion must be signed and carry at least one
  attribute.
- **JWT forward-auth** - fill **Issuer**, **Audience** and the **JWKS URL**, and set the
  **trusted proxy IPs** - required, since that is what stops anyone else forging the
  header.

Then mind three fields: **Applies to** (OIDC/SAML; empty = all three doors),
**Required groups** (empty lets in every account the IdP authenticates) and **Username
claim** (must be immutable - `preferred_username` where there is one). The rest of the options,
with what each one decides: [docs/configuration.md](docs/configuration.md).

Check the result under **System ▸ Access ▸ SSO Diagnostics**: the URLs to register, the
effective policy per provider, a live **Test** against the IdP, and the open SSO sessions.

## Security

os-sso is a login path into a firewall, so the [security model](docs/security.md) is
documented in its own right: what binds to which account, which groups a directory can
never fill, what is checked on the way back from the IdP, and how a revocation reaches all
three doors. The short version:

- Privileges are never stored in the session - the ACL resolves them per request.
- An asserted identity never binds to an account with a real local password, nor to a
  privileged account os-sso did not create.
- `admins` and any group carrying full-GUI / shell / user-manager rights only gain members
  through an explicit operator mapping.
- The local password (+ native TOTP) stays active as break-glass: keep one local admin.

## Development

Unit suite and an nine-suite end-to-end lab (Vagrant OPNsense + Authentik + Keycloak in
Docker), plus the translation template:
[docs/development.md](docs/development.md), [`test/`](test/).

```sh
php test/unit/run.php    # ~1,500 assertions, no setup
```

## License

BSD-2-Clause. © 2026 Maxime Wewer.
