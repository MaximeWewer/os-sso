# os-sso: single sign-on for OPNsense

Sign in to the OPNsense **WebGUI**, **captive portal** and **OpenVPN** with your identity
provider, over **OpenID Connect**, **SAML 2.0** or **JWT forward-auth**. Your IdP keeps the
passwords, MFA and passkeys. Its groups become OPNsense groups.

The local password keeps working, so you can still get in when the IdP is down.

![OPNsense login page with SSO buttons](assets/login_buttons.png)

## Install

Needs **OPNsense 25.7 or newer**. On 26.7, [update the firewall
first](docs/install.md#from-a-release).

Download the package from [Releases](../../releases), install it, then reload the WebGUI:

```sh
pkg config ABI                          # FreeBSD:14:amd64 or FreeBSD:15:amd64
pkg add os-sso-devel-*-FreeBSD-14.pkg   # the matching file from the Releases page
```

## Connect your identity provider

1. Register the firewall at your IdP and add a server in **System ▸ Access ▸ Servers**. Follow
   the page for your provider:

   | Provider                                            | Guide                                                      |
   |-----------------------------------------------------|------------------------------------------------------------|
   | Keycloak, Authentik, Entra ID, Okta, Google         | [OpenID Connect](docs/oidc.md) or [SAML 2.0](docs/saml.md) |
   | Any other OpenID Connect or SAML 2.0 provider       | The same pages                                             |
   | oauth2-proxy, Authelia, Cloudflare Access, Teleport | [JWT forward-auth](docs/jwt.md)                            |

2. Set **Required groups**. Left empty, every account of your IdP can sign in.
3. Click **Test** in **System ▸ Access ▸ SSO Diagnostics**, then log out and use the new
   button.

> **Keep a local administrator** in case SSO fails.

## What it does

| You want to                                                    | Use                                                                                                        |
|----------------------------------------------------------------|------------------------------------------------------------------------------------------------------------|
| Send each user to the right IdP from their e-mail address      | [E-mail box](docs/webgui.md#set-up-the-e-mail-box)                                                         |
| Give guests portal access for 2 hours, contractors on weekdays | [Portal time by group](docs/captive-portal.md#limit-time-and-access-hours)                                 |
| Open a VPN tunnel after a browser login with MFA               | [OpenVPN web-auth](docs/openvpn.md)                                                                        |
| Connect a headless VPN client                                  | [Device flow](docs/openvpn.md#clients-without-a-browser-device-flow)                                       |
| Call the OPNsense API from CI with a key that lives 15 minutes | [API access](docs/api.md)                                                                                  |
| Run Ansible without a stored API key                           | [oxlorg.opnsense collection](docs/automation.md#firewall-configuration-with-the-oxlorgopnsense-collection) |
| Manage SSO servers and VPN profiles from Ansible               | [Servers API](docs/automation.md#sso-servers), [profiles API](docs/automation.md#openvpn-profiles)         |
| Disable an account the moment the IdP does                     | [SCIM](docs/scim.md)                                                                                       |
| End open sessions when the IdP cannot push                     | [Revalidation](docs/sessions.md#check-sessions-with-the-idp)                                               |
| Grant `admins` for 15 minutes after a fresh MFA                | [Step-up elevation](docs/step-up.md)                                                                       |
| Send logins and refusals to a SIEM                             | [Audit log](docs/audit-log.md)                                                                             |
| Hear about an expiring secret or an IdP outage                 | [Monitoring](docs/monitoring.md)                                                                           |
| Run two firewalls                                              | [High availability](docs/high-availability.md)                                                             |

## Screenshots

| Server form                                                       | OpenVPN profile                                      |
|-------------------------------------------------------------------|------------------------------------------------------|
| ![Server form with the Keycloak preset](assets/server_config.png) | ![OpenVPN web-auth profile](assets/vpn_settings.png) |

![SSO Diagnostics: URLs to register, policy, open sessions](assets/sso_diagnostics.png)

## Documentation

| Topic                        | Pages                                                                                                                                                                                            |
|------------------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Connect an identity provider | [Install](docs/install.md), [Configuration](docs/configuration.md), [OIDC](docs/oidc.md), [SAML](docs/saml.md), [JWT](docs/jwt.md)                                                               |
| Choose where users sign in   | [WebGUI](docs/webgui.md), [Captive portal](docs/captive-portal.md), [OpenVPN](docs/openvpn.md)                                                                                                   |
| Manage accounts and rights   | [Accounts and groups](docs/accounts.md), [Step-up](docs/step-up.md), [Sessions](docs/sessions.md), [SCIM](docs/scim.md)                                                                          |
| Automate                     | [API keys](docs/api.md), [Automation](docs/automation.md)                                                                                                                                        |
| Operate                      | [Troubleshooting](docs/troubleshooting.md), [Monitoring](docs/monitoring.md), [Audit log](docs/audit-log.md), [Limits and flows](docs/limits.md), [High availability](docs/high-availability.md) |
| Review the security          | [Security](docs/security.md), [Threat model](docs/threat-model.md)                                                                                                                               |

A login is refused? Start with [Troubleshooting](docs/troubleshooting.md).

## License

BSD-2-Clause. © 2026 Maxime Wewer.
