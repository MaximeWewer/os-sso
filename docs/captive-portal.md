# Captive portal

Guests and staff sign in to the network with your identity provider, over OIDC or SAML. No
firewall account is needed.

## Set it up

1. Add an OIDC or SAML server.
2. In **Services ▸ Captive Portal ▸ Administration**, edit the zone and add that server under
   **Authentication**.
3. Build the portal template on the firewall:

   ```sh
   configctl sso build_cp_template     # /tmp/os-sso-cp-template.zip
   ```

4. Upload the zip under **Templates** and select it in the zone. Template names cannot contain
   a hyphen.
5. In the zone, allow clients to reach the **firewall WebGUI** and the **IdP** before they sign
   in.

![Captive portal with SSO buttons](../assets/cp_portal.png)

## Limit time and access hours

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
