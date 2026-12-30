# Security model

What os-sso allows, refuses and takes back. For recommended settings and accepted risks, see
the [threat model](threat-model.md).

## In short

- An IdP identity never takes over an administrator, or an account with a local password.
- `admins`, and any group with privileges, is filled only by a mapping you wrote.
- A logout or revocation ends the WebGUI session, the portal access and the VPN tunnels.
- The local password always works. **Keep one local administrator, with TOTP.**

## Account binding

The first login ties an account to the user's permanent ID at the IdP (OIDC `sub`, SAML
NameID). Later logins use that ID, so renaming a user at the IdP does not give them someone
else's account.

At a first login, os-sso looks for an account by username or verified e-mail:

| The account found is                               | Result                                                                |
|----------------------------------------------------|-----------------------------------------------------------------------|
| Created by os-sso, or has no usable local password | Bound                                                                 |
| Protected by a local password                      | Refused                                                               |
| Privileged, and not created by os-sso              | Refused                                                               |
| Already bound to another user of this server       | Refused                                                               |
| Already used by another server                     | Refused with **Strict account binding**; always refused if privileged |
| Not found                                          | Created if **Automatic user creation** is on                          |

*Privileged* means `root`, `admins`, and anyone whose privileges hand over the firewall: all
pages, users and groups, authentication servers, configuration restore, firmware, shell,
certificates, HA settings and similar.

**Strict account binding** is on for new servers. Turn it off only when two servers front the
**same** directory, e.g. Keycloak over OIDC and over SAML.

### Link an account by hand

To let an administrator use SSO, or to hand an account to a new user: **System ▸ Access ▸ SSO
Account Links**.

![SSO Account Links](../assets/sso_account_links.png)

1. Have the user try to sign in. The refusal in the audit log names their `subject`.
2. Choose the account and the server, paste the subject, and click **Link**.

The page needs *System: Access: SSO account links*. Treat it like an administrator privilege.

> A link names the server, not the IdP behind it. Never point an existing server at an
> unrelated IdP: its users could inherit the links. Add a new server instead.

### Unused accounts

Without SCIM, the firewall does not know that someone left. **Disable accounts unused for** *N*
days disables the accounts nobody has signed in to for that long. If the IdP still accepts the
user, their next login enables the account again.

It only applies to accounts created by an SSO login, without a local password. SCIM accounts
are left to the IdP.

### Two accounts on one uid

Versions up to 2026.11.1 could give two accounts the same uid
([advisory](https://github.com/MaximeWewer/os-sso/security/advisories/GHSA-wvvw-f723-h7ph)).
They share their groups, so os-sso refuses both. SSO Diagnostics lists them. To fix it:

1. Note the groups each account should have.
2. Delete the one that should not hold the uid, usually the one os-sso created.
3. Check the groups of the other. The next login creates the deleted one again.

## Groups

| Group on the firewall | Filled by                                         |
|-----------------------|---------------------------------------------------|
| Without privileges    | An IdP group of the same name, a mapping, or SCIM |
| With any privilege    | Only a **Group mapping** or **Default groups**    |

**Strict group sync** removes a group once the IdP stops sending it. It never removes a group
you assigned by hand, nor the last member of an administrator group. When several servers share
an account, a strict one also removes what the others granted.

## Step-up elevation

Users keep ordinary rights and get `admins`, or another sensitive group, for 15 minutes after a
fresh MFA login.

![SSO Elevation, with an active elevation](../assets/sso_elevation.png)

1. On the OIDC or SAML server, set:

   | Field                          | Example                         |
   |--------------------------------|---------------------------------|
   | Elevated groups (step-up)      | `admins`                        |
   | Group mapping                  | `firewall-admins:admins`        |
   | Elevation time (minutes)       | `15`                            |
   | Step-up authentication context | The value your IdP uses for MFA |

2. Give those users the privilege *System: Access: SSO elevation*, through a group they always
   have.
3. They click **Step up** in **System ▸ Access ▸ SSO Elevation**, and sign in again.

Good to know:

- Without a **Step-up authentication context**, a step-up is a new login; MFA is then up to the
  IdP.
- A group elevated on one server is elevated on all of them, JWT and SCIM included.
- The group is removed at the end of the time, at most 10 minutes late, or with **End elevation
  now**.
- Every open session of the account has the group meanwhile.
- A group you assigned by hand stays. SSO Diagnostics lists who holds one without a step-up.
- Keep a local administrator: between two step-ups, these users have no administrator rights.

## Ending access

| Trigger                                                                    | When it acts                     |
|----------------------------------------------------------------------------|----------------------------------|
| Logout at the IdP ([back- or front-channel](services.md#logout), SAML SLO) | At once                          |
| [SCIM](scim.md) deactivation                                               | At once                          |
| **End** in SSO Diagnostics                                                 | At once                          |
| **Maximum session lifetime**                                               | Within 10 minutes                |
| Revalidation                                                               | At the interval you set          |
| **Deprovision on refused login**                                           | At the user's next login attempt |

Privileged accounts and accounts with a local password are never disabled from outside, so that
a mistake at the IdP cannot lock you out. Their sessions still end, and the audit log shows
`deprovision_skipped`: disable the account by hand.

### Revalidation with the IdP (OIDC)

For an IdP that cannot reach the firewall. **Revalidate sessions every (minutes)** makes the
firewall ask the IdP about each open session.

| The IdP answers                                   | The session                                |
|---------------------------------------------------|--------------------------------------------|
| Still valid, required group still held            | Continues                                  |
| Revoked, account disabled, or required group lost | Ends                                       |
| Nothing: down or unreachable                      | Continues. Logged as `revalidation_failed` |

The IdP must issue a refresh token:

| IdP                       | Add                                                                              |
|---------------------------|----------------------------------------------------------------------------------|
| Keycloak                  | Nothing                                                                          |
| Entra ID, Okta, Authentik | `offline_access` in **Scopes**                                                   |
| Google                    | `access_type=offline` and `prompt=consent` in **Extra authorization parameters** |

It runs every 10 minutes at most. Group changes are applied at the next login.

## The Base URL

Every URL given to the IdP is built from **Base URL**. Use the name your users open. Register
exact redirect URLs at the IdP, never wildcards.

## What is checked on a login

- **OIDC**: signature (asymmetric only), issuer, audience, `nonce`, `state`, PKCE, expiry, and
  the issuer of the response (RFC 9207). With the options on: `acr`, `auth_time`, JARM, DPoP.
- **SAML**: signature (SHA-256), audience, validity dates, single use, and that this browser
  asked for it. With the options on: authentication context and age.
- **JWT**: source address of the proxy, signature, issuer, audience, expiry. With the options
  on: age and single use.
- **All**: a disabled or expired local account is refused, and requests are rate limited by
  address.

A token made for another purpose, such as a logout token, is refused as a login.

## When the IdP is down

SSO logins fail; the local password works. Open sessions continue. VPN clients with an OpenVPN
auth token keep their tunnel.

## Where secrets are

| Secret                                    | Where                                                                         |
|-------------------------------------------|-------------------------------------------------------------------------------|
| Client secrets, private keys, SCIM tokens | `config.xml`, in clear like other OPNsense credentials. Encrypt your backups. |
| Refresh tokens                            | `/var/db/os-sso`, readable by root only, deleted with the session             |

They are never written to the logs.
