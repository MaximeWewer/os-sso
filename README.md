# os-sso: single sign-on for OPNsense

Sign in to the OPNsense **WebGUI**, **captive portal** and **OpenVPN** with your identity
provider, over **OpenID Connect**, **SAML 2.0** or **JWT forward-auth**. Your IdP keeps the
passwords, MFA and passkeys. Its groups become OPNsense groups.

The local password keeps working, so you can still get in when the IdP is down.

![OPNsense login page with SSO buttons](assets/login_form.png)

## Install

Needs **OPNsense 25.7 or newer**. On 26.7, [update the firewall
first](docs/install.md#from-a-release).

```sh
pkg config ABI                          # FreeBSD:14:amd64 or FreeBSD:15:amd64
pkg add os-sso-devel-*-FreeBSD-14.pkg   # the matching file from the Releases page
```

Download the package from [Releases](../../releases), then reload the WebGUI.

## Quick start: Keycloak

1. In Keycloak, create a **confidential** client:

   | Setting            | Value                                                          |
   |--------------------|----------------------------------------------------------------|
   | Client ID          | `opnsense`                                                     |
   | Valid redirect URI | `https://fw.example.com/api/sso/oidc/callback`                 |
   | Mapper             | *Group Membership*, claim name `groups`, *Full group path* off |

2. In OPNsense, open **System ▸ Access ▸ Servers ▸ ＋** and choose the type **OpenID Connect**:

   | Field                     | Value                                 |
   |---------------------------|---------------------------------------|
   | Preset                    | Keycloak                              |
   | Issuer URL                | `https://kc.example.com/realms/corp`  |
   | Client ID / Client Secret | `opnsense` / the secret from Keycloak |
   | Base URL                  | `https://fw.example.com`              |
   | Required groups           | `firewall-admins`                     |
   | Group mapping             | `firewall-admins:admins`              |
   | Automatic user creation   | on                                    |

3. Open **System ▸ Access ▸ SSO Diagnostics** and click **Test**.
4. Log out and use the new button. **Keep a local administrator** in case SSO fails.

> **Required groups** decides who gets in. Left empty, every account of your IdP can sign in.

Other providers: [Entra ID, Okta, Google, Authentik](docs/oidc.md#providers) ·
[SAML](docs/saml.md) · [oauth2-proxy, Authelia, Cloudflare Access](docs/jwt.md)

## What it does

| You want to                                                    | Use                                                                                                        |
|----------------------------------------------------------------|------------------------------------------------------------------------------------------------------------|
| Give guests portal access for 2 hours, contractors on weekdays | [Portal time by group](docs/services.md#time-and-access-hours)                                             |
| Open a VPN tunnel after a browser login with MFA               | [OpenVPN web-auth](docs/openvpn.md)                                                                        |
| Connect a headless VPN client                                  | [Device flow](docs/openvpn.md#clients-without-a-browser-device-flow)                                       |
| Call the OPNsense API from CI with a key that lives 15 minutes | [API access](docs/api.md)                                                                                  |
| Manage SSO servers and VPN profiles from Ansible               | [Servers API](docs/api.md#manage-the-sso-servers), [profiles API](docs/api.md#manage-the-openvpn-profiles) |
| Disable an account the moment the IdP does                     | [SCIM](docs/scim.md)                                                                                       |
| End open sessions when the IdP cannot push                     | [Revalidation](docs/security.md#revalidation-with-the-idp-oidc)                                            |
| Grant `admins` for 15 minutes after a fresh MFA                | [Step-up elevation](docs/security.md#step-up-elevation)                                                    |
| Send logins and refusals to a SIEM                             | [Audit log](docs/diagnostics.md#audit-log)                                                                 |
| Hear about an expiring secret or an IdP outage                 | [Diagnostics](docs/diagnostics.md)                                                                         |
| Run two firewalls                                              | [High availability](docs/high-availability.md)                                                             |

## Screenshots

| Server form                                                       | OpenVPN profile                                      |
|-------------------------------------------------------------------|------------------------------------------------------|
| ![Server form with the Keycloak preset](assets/server_config.png) | ![OpenVPN web-auth profile](assets/vpn_settings.png) |

![SSO Diagnostics: URLs to register, policy, open sessions](assets/sso_diagnostics.png)

## Documentation

[Install](docs/install.md) · [Configuration](docs/configuration.md) ·
[OIDC](docs/oidc.md) · [SAML](docs/saml.md) · [JWT](docs/jwt.md) ·
[WebGUI and portal](docs/services.md) · [OpenVPN](docs/openvpn.md) · [API](docs/api.md) ·
[SCIM](docs/scim.md) · [Diagnostics](docs/diagnostics.md) ·
[High availability](docs/high-availability.md) · [Security](docs/security.md) ·
[Threat model](docs/threat-model.md) · [Development](docs/development.md)

A login is refused? Start with [Troubleshooting](docs/diagnostics.md#troubleshooting).

## License

BSD-2-Clause. © 2026 Maxime Wewer.
