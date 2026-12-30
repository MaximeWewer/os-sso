# os-sso documentation

New here? [Install](install.md), then open the page for your provider below. A login is
refused? See [Troubleshooting](troubleshooting.md).

## Connect an identity provider

| Page                              | What you find                                       |
|-----------------------------------|-----------------------------------------------------|
| [Install](install.md)             | Package, upgrade notes, removal                     |
| [Configuration](configuration.md) | The options every server type shares                |
| [OpenID Connect](oidc.md)         | Keycloak, Authentik, Entra ID, Okta, Google         |
| [SAML 2.0](saml.md)               | Metadata, URLs, what the assertion needs            |
| [JWT forward-auth](jwt.md)        | oauth2-proxy, Authelia, Cloudflare Access, Teleport |

## Choose where users sign in

| Page                                | What you find                               |
|-------------------------------------|---------------------------------------------|
| [WebGUI](webgui.md)                 | Login buttons, e-mail box, Logout menu item |
| [Captive portal](captive-portal.md) | Portal template, time and access hours      |
| [OpenVPN](openvpn.md)               | Browser login, clients without a browser    |

## Manage accounts and rights

| Page                               | What you find                                              |
|------------------------------------|------------------------------------------------------------|
| [Accounts and groups](accounts.md) | Which account a login gets, links by hand, unused accounts |
| [Step-up elevation](step-up.md)    | `admins` for 15 minutes, after a fresh MFA login           |
| [Sessions and logout](sessions.md) | What ends a session, and how fast                          |
| [SCIM 2.0](scim.md)                | Accounts created and disabled by the IdP                   |

## Automate

| Page                             | What you find                                               |
|----------------------------------|-------------------------------------------------------------|
| [API keys from your IdP](api.md) | Short-lived keys for scripts, CI and people, with workflows |
| [Automation](automation.md)      | SSO servers and VPN profiles from Ansible                   |

## Operate

| Page                                           | What you find                                              |
|------------------------------------------------|------------------------------------------------------------|
| [Troubleshooting](troubleshooting.md)          | Why a login is refused, and the fix                        |
| [Monitoring](monitoring.md)                    | SSO Diagnostics, widget, expiry and outage warnings        |
| [Audit log](audit-log.md)                      | SIEM, alerts, every event                                  |
| [Limits, timings and network flows](limits.md) | Request limits, scheduled job, what to open on the network |
| [High availability](high-availability.md)      | What to synchronize, what happens at a failover            |

## Review the security

| Page                            | What you find                                            |
|---------------------------------|----------------------------------------------------------|
| [Security](security.md)         | Recommended settings, what is checked, where secrets are |
| [Threat model](threat-model.md) | What is trusted, which risks remain                      |

Contributing? See [Development](development.md).
