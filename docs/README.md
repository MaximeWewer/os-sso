# os-sso documentation

## Set up

|                                   |                                                     |
|-----------------------------------|-----------------------------------------------------|
| [Install](install.md)             | Package, verification, upgrade notes, removal       |
| [Configuration](configuration.md) | The options every server type shares                |
| [OpenID Connect](oidc.md)         | Keycloak, Authentik, Entra ID, Okta, Google         |
| [SAML 2.0](saml.md)               | Metadata, SP URLs, what the assertion needs         |
| [JWT forward-auth](jwt.md)        | oauth2-proxy, Authelia, Cloudflare Access, Teleport |

## Use

|                                          |                                                                                             |
|------------------------------------------|---------------------------------------------------------------------------------------------|
| [WebGUI and captive portal](services.md) | Buttons, e-mail box, portal template, access hours, logout                                  |
| [OpenVPN](openvpn.md)                    | Browser login, device flow, taking a server off SSO                                         |
| [API](api.md)                            | Short-lived API keys from your IdP or CI, with workflows; the servers and VPN profiles APIs |
| [SCIM 2.0](scim.md)                      | Accounts created and disabled by the IdP                                                    |

## Run

|                                           |                                                          |
|-------------------------------------------|----------------------------------------------------------|
| [Diagnostics](diagnostics.md)             | Troubleshooting, audit log, alerts, expiring credentials |
| [High availability](high-availability.md) | What to synchronize, what stays local                    |
| [Security model](security.md)             | Account binding, groups, step-up, revocation             |
| [Threat model](threat-model.md)           | What is trusted, what is left over, recommended settings |
| [Development](development.md)             | Tests, lab, translations                                 |
