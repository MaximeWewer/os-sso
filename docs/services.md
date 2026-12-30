# WebGUI and captive portal

For OpenVPN, see [its own page](openvpn.md). **Applies to**, on each server, says which
services it opens; empty means all three.

## WebGUI

Each server adds a button to the login page.

To hide it and keep the login working, tick **Hide login button** and give users the **Login
(direct link)** shown in SSO Diagnostics. It suits bookmarks and IdP app launchers.

Removing `webgui` from **Applies to** does more: it refuses WebGUI logins through that server.

### Sign in with an e-mail address

With several IdPs, one box can replace a row of buttons. List each server's domains in **E-mail
domains**, e.g. `corp.example` on one and `partner.example` on the other. `jane@corp.example`
then goes to the first.

Subdomains are included, and the most specific domain wins. OIDC providers receive the address,
so users do not type it twice. The box only picks the IdP; that IdP still decides who gets in.

## Captive Portal

1. Add an OIDC or SAML server.
2. In **Services ▸ Captive Portal ▸ Administration**, edit the zone and add that server under
   **Authentication**.
3. Build the portal template on the firewall:

   ```sh
   configctl sso build_cp_template     # /tmp/os-sso-cp-template.zip
   ```

4. Upload the zip under **Templates** and select it in the zone. Template names cannot contain
   a hyphen.
5. In the zone, allow clients to reach the **firewall WebGUI** and the **IdP** before they
   sign in.

![Captive portal with SSO buttons](../assets/cp_portal.png)

### Time and access hours

**Portal time by group** sets how long each IdP group may stay, and when. The first match wins:

```text
guests:2h, contractors:8h@08:00-19:00/mon-fri, night:10h@22:00-07:00, *:1d
```

| Part              | Format                                               |
|-------------------|------------------------------------------------------|
| Group             | IdP group name, or `*` for everyone                  |
| Duration          | `30m`, `2h`, `1d`. A bare number is minutes          |
| Window (optional) | `@HH:MM-HH:MM`, firewall time. It can cross midnight |
| Days (optional)   | `/mon-fri` or `/sat,sun`                             |

Outside the window the login is refused, and a session never runs past its end.

**Portal duration claim** reads a number of seconds from a claim instead. If both apply, the
shorter one wins. With neither, the zone's own timeouts apply.

## Logout

**Logout** also signs the user out of the IdP, for OIDC and SAML. Register the
[OIDC](oidc.md#at-the-idp) or [SAML](saml.md#set-it-up) logout URLs.

To let the IdP end firewall sessions:

| IdP                          | Use                                                                              |
|------------------------------|----------------------------------------------------------------------------------|
| Keycloak, Authentik, Okta... | **Back-channel logout** URL. The IdP calls the firewall, so it must reach it.    |
| Entra ID                     | **Front-channel logout** URL. The IdP must send `sid`.                           |
| SAML                         | **Single Logout** URL                                                            |
| None of these                | [Revalidation](security.md#revalidation-with-the-idp-oidc) or a session lifetime |

A logout ends the WebGUI session, the portal access and the VPN tunnels opened by that login.
