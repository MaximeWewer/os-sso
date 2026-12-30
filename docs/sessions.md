# Sessions and logout

What closes a WebGUI session, a portal access or a VPN tunnel, and how fast.

## What ends a session

| Trigger                                                    | When it acts                     |
|------------------------------------------------------------|----------------------------------|
| Logout at the IdP ([set it up](#let-the-idp-end-sessions)) | At once                          |
| [SCIM](scim.md) deactivation                               | At once                          |
| **End** in SSO Diagnostics                                 | At once                          |
| **Maximum session lifetime**                               | Within 10 minutes                |
| [Revalidation](#check-sessions-with-the-idp)               | At the interval you set          |
| **Deprovision on refused login**                           | At the user's next login attempt |

A logout ends the WebGUI session, the portal access and the VPN tunnels opened by that login.

## Log out of the firewall and the IdP

**Logout** in the WebGUI also signs the user out of the IdP, for OIDC and SAML. Register the
[OIDC](oidc.md#at-the-idp) or [SAML](saml.md#set-it-up) logout URLs.

## Let the IdP end sessions

Give the IdP the URL it supports:

| IdP                          | Use                                                                           |
|------------------------------|-------------------------------------------------------------------------------|
| Keycloak, Authentik, Okta... | **Back-channel logout** URL. The IdP calls the firewall, so it must reach it. |
| Entra ID                     | **Front-channel logout** URL. The IdP must send `sid`.                        |
| SAML                         | **Single Logout** URL                                                         |
| None of these                | [Revalidation](#check-sessions-with-the-idp) or a session lifetime            |

## Check sessions with the IdP

For an OIDC provider that cannot reach the firewall. **Revalidate sessions every (minutes)**
makes the firewall ask the IdP about each open session.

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

## Accounts that stay enabled

Privileged accounts and accounts with a local password are never disabled from outside, so that
a mistake at the IdP cannot lock you out. Their sessions still end, and the audit log shows
`deprovision_skipped`: disable the account by hand.
