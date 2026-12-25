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
| **Username claim/attribute** | Must be immutable and IdP-administered: `preferred_username`, not `email`. |
| **Required groups** | Empty lets in *every* account the IdP authenticates - WebGUI, portal and VPN alike. |
| **Automatic user creation** | Off by default; on, it writes users into `config.xml` with no local password. |
| **Strict account binding** | On for a newly added server. Turn it off only when two servers front the *same* directory - see [Account binding](security.md#account-binding). |
| **Default groups** | Granted to every account this provider signs in, whatever the IdP asserts - so never a privileged group unless that is the point. |
| **Group mapping** | An explicit mapping may target ACL-bearing groups (including `admins`); the 1:1 name fallback refuses every group carrying firewall privileges. |
| **Strict group sync** | Off = additive. On, revokes only what os-sso granted, never the last privileged member. |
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

Then, per type:

- [OpenID Connect](oidc.md) - client authentication, hardening, groups claim, Entra ID.
- [SAML 2.0](saml.md) - metadata, SP endpoints, assertion requirements.
- [JWT forward-auth](jwt.md) - trusted proxies, replay window.

And per door: [WebGUI, Captive Portal, OpenVPN](services.md).
