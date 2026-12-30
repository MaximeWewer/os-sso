# Security

How to set os-sso up safely, and what it checks for you. The [threat model](threat-model.md)
covers what it trusts and which risks remain.

**Keep one local administrator, with TOTP.** The local password always works, even when the IdP
does not.

## Recommended settings

| Setting                                                        | Value                                                                                                        |
|----------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------|
| **Required groups**                                            | Always set. If your IdP sends no groups (Google): user creation off, accounts created by hand, and no portal |
| **Applies to**                                                 | Only the services this server is for                                                                         |
| **Strict account binding**, **Strict group sync**              | On, unless two servers front one directory                                                                   |
| **Username claim**                                             | A value the user cannot change                                                                               |
| **Elevated groups** + **Step-up authentication context**       | Your privileged groups, and the value that means MFA                                                         |
| **Maximum session lifetime**                                   | One working day at most for administrators                                                                   |
| **Back-channel logout**, SCIM or **Revalidate sessions every** | At least one per server                                                                                      |
| **Maximum token age** or **Single-use tokens**                 | One of them on every server with **API token exchange**                                                      |
| **Require the username to match**, **Strict User/CN Matching** | On, for a VPN with one certificate per user                                                                  |
| Access to the WebGUI                                           | As narrow as possible. VPN web-auth, back-channel logout and SCIM use the same web server and must reach it  |

Register exact redirect URLs at the IdP, never wildcards. They are all built from **Base URL**:
use the name your users open.

## What is checked on a login

- **OIDC**: signature (asymmetric only), issuer, audience, `nonce`, `state`, PKCE, expiry, and
  the issuer of the response (RFC 9207). With the options on: `acr`, `auth_time`, JARM, DPoP.
- **SAML**: signature (SHA-256), audience, validity dates, single use, and that this browser
  asked for it. With the options on: authentication context and age.
- **JWT**: source address of the proxy, signature, issuer, audience, expiry. With the options
  on: age and single use.
- **All**: a disabled or expired local account is refused, and requests are [limited by
  address](limits.md#request-limits).

A token made for another purpose, such as a logout token, is refused as a login.

## What the IdP cannot do on its own

- Take over an administrator, or an account with a local password.
  [Accounts](accounts.md#how-a-login-finds-its-account)
- Fill `admins`, or any group with privileges, without a mapping you wrote.
  [Groups](accounts.md#which-groups-a-user-gets)
- Disable a privileged account. [Sessions](sessions.md#accounts-that-stay-enabled)

## When the IdP is down

SSO logins fail; the local password works. Open sessions continue. VPN clients with an OpenVPN
auth token keep their tunnel.

## Where secrets are stored

| Secret                                    | Where                                                                         |
|-------------------------------------------|-------------------------------------------------------------------------------|
| Client secrets, private keys, SCIM tokens | `config.xml`, in clear like other OPNsense credentials. Encrypt your backups. |
| Refresh tokens                            | `/var/db/os-sso`, readable by root only, deleted with the session             |

They are never written to the logs.
