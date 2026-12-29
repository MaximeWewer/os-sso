# Configuring an authentication server

**System ▸ Access ▸ Servers ▸ ＋ Add**, then pick the **Type** (*OpenID Connect*,
*SAML 2.0* or *JWT forward-auth*). Every field carries its own help in the form; below is
only what is easy to get wrong, and shared by all three types.

**Preset** (OIDC/SAML) fills the form with starting values for Keycloak, Authentik,
Microsoft Entra ID, Google or Okta, and shows what to set up at the IdP for it. It only
fills fields that are still empty (and only ever ticks a checkbox), never one you typed,
and nothing is applied behind your back at login time: the saved server is exactly what
the form showed. The parts only you know stay as `<placeholders>` (host, realm, tenant),
which the URL fields refuse to save until replaced.

| Option | What to watch |
|---|---|
| **Applies to** (OIDC/SAML) | Which of *webgui*, *portal*, *vpn* this provider serves. Empty = all three, so a provider added for the portal is also a WebGUI door. JWT forward-auth has no such field: it only ever serves the WebGUI. |
| **Base URL** (required, OIDC/SAML) | Every URL the IdP is given is built from it; the fallback would trust the request `Host`. Mind a reverse proxy or port-forward - see [Security](security.md#the-base-url). |
| **Username claim/attribute** | Must be immutable and IdP-administered: `preferred_username` where there is one. An email address is a valid account name (Entra ID, Okta and Google call their users that). With the claim `email`, the IdP must send `email_verified: true`, or only accounts already linked can sign in. |
| **Required groups** | Empty lets in *every* account the IdP authenticates - WebGUI, portal and VPN alike. Applies to the API token exchange too. |
| **Automatic user creation** | Off by default; on, it writes users into `config.xml` with no local password. |
| **Strict account binding** | On for a newly added server. Turn it off only when two servers front the *same* directory - see [Account binding](security.md#account-binding). |
| **Default groups** | Granted to every account this provider signs in, whatever the IdP asserts - so never a privileged group unless that is the point. |
| **Group mapping** | An explicit mapping may target ACL-bearing groups (including `admins`); the 1:1 name fallback refuses every group carrying firewall privileges. |
| **Strict group sync** | On for a newly added server; servers saved before keep what they have. Off = additive: a group taken away at the IdP stays here. On, revokes only what os-sso granted, never the last privileged member. |
| **Deprovision on refused login** | Disables the account behind a refused login, and re-enables it when the IdP allows that account again. Does nothing without *Required groups*. |
| **Disable accounts unused for** | Days without an SSO login after which the sweeper disables an account this provider created - see [Unused accounts](security.md#unused-accounts). 0 = off. |
| **Maximum session lifetime** | The WebGUI timeout is *idle*-only. Applies to the portal client and the VPN tunnel too (capped at 24 h there) - see [Sessions](security.md#sessions). |
| **Portal time by group** / **Portal duration claim** | How long a captive-portal client may stay and when it may come in, from its IdP groups and a duration claim - see [Captive Portal](services.md#time-and-access-hours). |
| **Revalidate sessions every** (OIDC) | Asks the IdP with the login's refresh token whether it still stands behind each session, and ends those it does not; an IdP outage ends nothing. Needs `offline_access` for most IdPs - see [Revalidation](security.md#revalidation-with-the-idp-oidc). |
| **Elevated groups (step-up)** / **Elevation time** / **Step-up authentication context** | Groups only a step-up login (fresh authentication, MFA) grants, for a limited time; users step up from *SSO Elevation* - see [Step-up elevation](security.md#step-up-elevation). |
| **Default landing URL** | Where a WebGUI login lands when no page was requested (a same-site path such as `/ui/dashboard`). Also where a user who is already signed in lands when opening a login link. |
| **E-mail domains** (OIDC/SAML) | Domains this provider serves: an e-mail box on the sign-in pages routes an address to it - see [Sign in with an e-mail address](services.md#sign-in-with-an-e-mail-address). |
| **Login button label** / **Hide login button** | The button's text (defaults to the server name), or no button at all while the login link keeps working - see [WebGUI](services.md#webgui). |
| **SCIM provisioning** | Token **and** source addresses, both required - see [SCIM](scim.md). |
| **SCIM may create groups** | Off by default. Created groups carry no privilege, and the IdP manages only the ones it created. |

## Through the API

Core has no API for **System ▸ Access ▸ Servers**, so os-sso offers one for its own
server types (`oidc`, `saml`, `jwt`), for Ansible, Terraform or a script. Give the API
user the privilege *System: Access: SSO servers (API)* - an escalation like core's
*Servers* page, since a server's group mapping can make anyone it signs in an
administrator, so os-sso never lets a directory fill a group holding it.

| Call | Does |
|---|---|
| `GET /api/sso/servers/search` | the SSO servers: name, type, *Applies to* |
| `GET /api/sso/servers/schema/{type}` | the fields a type takes: label, `string` or `boolean`, default, whether it is a secret, help |
| `GET /api/sso/servers/get/{name}` | one server, every field of its type |
| `POST /api/sso/servers/add` | `{"server": {"type": "oidc", "name": "…", …}}` |
| `POST /api/sso/servers/set/{name}` | `{"server": {…}}` - only the fields sent change |
| `POST /api/sso/servers/del/{name}` | remove it |

The rules are the page's: the fields are the ones the type declares, each value goes
through that field's own check (a refusal comes back as `"validations": {"field":
"message"}`), defaults apply on `add` as the page pre-fills them, and the name follows
core's pattern and is unique among all servers. A boolean takes `true`/`false` (or
`1`/`0`), a list field a JSON array or a comma-separated string. Beyond the page:

- secrets - client secret, private keys, SCIM token - are never read back: `get` shows
  `********` when one is set, and `********` sent back keeps the stored value, so a
  playbook can round-trip what it read;
- a server cannot be renamed or change type: accounts, VPN profiles and portal zones refer
  to it by name - delete it and add a new one;
- a server still used by a VPN web-auth profile or a captive-portal zone is not deleted;
- each change is a configuration revision and an audit event (`provider_added`,
  `provider_changed` with the fields, `provider_deleted`) naming the API user.

```sh
curl -su "$KEY:$SECRET" -H 'Content-Type: application/json' \
  https://fw.example/api/sso/servers/add -d '{"server": {
    "type": "oidc", "name": "keycloak",
    "sso_issuer": "https://kc.example/realms/corp", "sso_client_id": "opnsense",
    "sso_client_secret": "…", "sso_base_url": "https://fw.example",
    "sso_required_groups": ["firewall-admins"], "sso_group_map": "firewall-admins:admins"}}'
```

Then, per type:

- [OpenID Connect](oidc.md) - client authentication, hardening, groups claim, Entra ID.
- [SAML 2.0](saml.md) - metadata, SP endpoints, assertion requirements.
- [JWT forward-auth](jwt.md) - trusted proxies, replay window.

And per door: [WebGUI, Captive Portal, OpenVPN](services.md).
