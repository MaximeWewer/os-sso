# Configuration

**System ▸ Access ▸ Servers ▸ ＋**, then choose the type: *OpenID Connect*, *SAML 2.0* or
*JWT forward-auth*. Every field has its own help in the form.

![Server form with the Keycloak preset](../assets/server_config.png)

**Preset** (OIDC, SAML) fills the empty fields for Keycloak, Authentik, Entra ID, Google or
Okta, and says what to set up at the IdP. Replace the `<placeholders>`: the form refuses to
save them.

## Set these first

| Option                       | Recommended                | Why                                                                                             |
|------------------------------|----------------------------|-------------------------------------------------------------------------------------------------|
| **Base URL** (OIDC, SAML)    | `https://fw.example.com`   | Every URL given to the IdP is built from it.                                                    |
| **Required groups**          | Your admin or user group   | Empty lets in **every** account of the IdP.                                                     |
| **Applies to** (OIDC, SAML)  | Only the services you need | Empty means WebGUI, portal **and** VPN. A JWT server only serves the WebGUI.                    |
| **Username claim**           | `preferred_username`       | Must be a value the user cannot change. With `email`, the IdP must send `email_verified: true`. |
| **Maximum session lifetime** | `28800` (8 h)              | The WebGUI timeout only counts idle time. Portal and VPN sessions are capped at 24 h.           |

## Accounts

| Option                           | Effect                                                                                                                 |
|----------------------------------|------------------------------------------------------------------------------------------------------------------------|
| **Automatic user creation**      | Off: the account must already exist. On: it is created without a local password.                                       |
| **Strict account binding**       | On for new servers. Turn it off only when two servers front the same directory. [Details](security.md#account-binding) |
| **Deprovision on refused login** | Disables an account refused by *Required groups*; the next allowed login enables it again.                             |
| **Disable accounts unused for**  | Days without an SSO login before the account is disabled. `0` = off. [Details](security.md#unused-accounts)            |
| **SCIM** options                 | The IdP creates and disables accounts itself. [SCIM](scim.md)                                                          |

## Groups

| Option                        | Effect                                                                                                   |
|-------------------------------|----------------------------------------------------------------------------------------------------------|
| **Group mapping**             | `idp-group:opnsense-group`, e.g. `firewall-admins:admins`. Needed for any group that carries privileges. |
| **Default groups**            | Given to everyone who signs in through this server.                                                      |
| **Strict group sync**         | On for new servers: a group removed at the IdP is removed here. Off: it stays.                           |
| **Elevated groups (step-up)** | Granted for a few minutes after a fresh MFA login. [Details](security.md#step-up-elevation)              |

IdP groups without a mapping match OPNsense groups of the same name, but only groups that carry
no privilege.

## Sign-in

| Option                                               | Effect                                                                                           |
|------------------------------------------------------|--------------------------------------------------------------------------------------------------|
| **Login button label** / **Hide login button**       | Text of the button; or no button, with the login link still working.                             |
| **E-mail domains**                                   | Routes an e-mail address to this server. [Details](services.md#sign-in-with-an-e-mail-address)   |
| **Default landing URL**                              | Page shown after login, e.g. `/ui/dashboard`.                                                    |
| **Portal time by group** / **Portal duration claim** | How long a portal client stays, and when. [Details](services.md#time-and-access-hours)           |
| **Revalidate sessions every** (OIDC)                 | Ends the sessions the IdP no longer backs. [Details](security.md#revalidation-with-the-idp-oidc) |

## Next

- Your provider: [OIDC](oidc.md), [SAML](saml.md) or [JWT](jwt.md).
- Your service: [WebGUI and portal](services.md), [OpenVPN](openvpn.md).
- The same settings from Ansible or Terraform: [servers API](api.md#manage-the-sso-servers).
