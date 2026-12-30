# Accounts and groups

Which firewall account a login uses, and which groups it gets.

## How a login finds its account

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

### What counts as privileged

*Privileged* means `root`, `admins`, and anyone whose privileges hand over the firewall: all
pages, users and groups, authentication servers, configuration restore, firmware, shell,
certificates, HA settings and similar.

### Two servers for one directory

**Strict account binding** is on for new servers. Turn it off only when two servers front the
**same** directory, e.g. Keycloak over OIDC and over SAML.

## Link an account by hand

To let an administrator use SSO, or to hand an account to a new user: **System ▸ Access ▸ SSO
Account Links**.

![SSO Account Links](../assets/sso_account_links.png)

1. Have the user try to sign in. The refusal in the audit log names their `subject`.
2. Choose the account and the server, paste the subject, and click **Link**.

The page needs *System: Access: SSO account links*. Treat it like an administrator privilege.

> A link names the server, not the IdP behind it. Never point an existing server at an
> unrelated IdP: its users could inherit the links. Add a new server instead.

If a server that accounts are linked to starts naming another IdP, the audit log shows
`provider_issuer_changed`.

## Which groups a user gets

| Group on the firewall | Filled by                                         |
|-----------------------|---------------------------------------------------|
| Without privileges    | An IdP group of the same name, a mapping, or SCIM |
| With any privilege    | Only a **Group mapping** or **Default groups**    |

**Strict group sync** removes a group once the IdP stops sending it. It never removes a group
you assigned by hand, nor the last member of an administrator group. When several servers share
an account, a strict one also removes what the others granted.

To grant a privileged group for a few minutes only, use [step-up elevation](step-up.md).

## Disable unused accounts

Without SCIM, the firewall does not know that someone left. **Disable accounts unused for** *N*
days disables the accounts nobody has signed in to for that long. If the IdP still accepts the
user, their next login enables the account again.

It only applies to accounts created by an SSO login, without a local password. SCIM accounts
are left to the IdP.

## Separate two accounts that share a uid

Versions up to 2026.11.1 could give two accounts the same uid
([advisory](https://github.com/MaximeWewer/os-sso/security/advisories/GHSA-wvvw-f723-h7ph)).
They share their groups, so os-sso refuses both. SSO Diagnostics lists them. To fix it:

1. Note the groups each account should have.
2. Delete the one that should not hold the uid, usually the one os-sso created.
3. Check the groups of the other. The next login creates the deleted one again.
