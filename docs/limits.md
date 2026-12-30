# Limits, timings and network flows

What the firewall enforces on its own. These values are fixed: there is no setting for them.

## Request limits

Each source address may make this many requests in a minute. Above that, the firewall answers
**429** and writes one `rate_limited` line in the [audit log](audit-log.md).

| Request                                                  | Per minute                     |
|----------------------------------------------------------|--------------------------------|
| Start a login, or come back from the IdP (OIDC, SAML)    | 60 each                        |
| E-mail box                                               | 60                             |
| JWT forward-auth, refused before the proxy is recognized | 30                             |
| Token exchange for an API key                            | 30                             |
| OIDC back-channel and front-channel logout               | 120 each                       |
| SAML metadata, SAML logout                               | 20 each                        |
| SCIM                                                     | 600, and 20 with a wrong token |

**A login that succeeds is not counted**, up to 10 a minute for one account. An office behind
one NAT can sign in at the same time; only abandoned and refused logins use up its limit.

The address is the one that connects to the firewall; `X-Forwarded-For` is not read. VPN and
captive portal users must therefore reach the firewall without a proxy in between.

The local username and password have OPNsense's own lockout, not these limits.

## Timings

| What                                                 | How long                                              |
|------------------------------------------------------|-------------------------------------------------------|
| Finish a login once started                          | 10 minutes                                            |
| Logins open at once in one browser (OIDC)            | 5; an older one must be started again                 |
| Portal access or VPN tunnel, without a shorter limit | 24 hours                                              |
| Clock difference accepted with the IdP               | 60 seconds for OIDC, 180 for SAML, adjustable for JWT |
| IdP discovery document and signing keys (OIDC, JWT)  | Read again every hour                                 |
| SAML metadata                                        | Read again every 24 hours                             |

When an OIDC or JWT provider changes its signing keys, there is nothing to do: a token signed
with an unknown key makes the firewall fetch the keys again, once a minute at most. After any
other change at the IdP, click **Flush caches** in [SSO
Diagnostics](monitoring.md#sso-diagnostics).

## Scheduled job

The package adds a job in **System ▸ Settings ▸ Cron**, *os-sso: end SSO sessions past their
maximum lifetime*. **Keep it enabled.** Every 10 minutes it:

- ends elevations and deletes API keys that are past their time;
- disables unused accounts;
- ends expired sessions, and [checks the others with the
  IdP](sessions.md#check-sessions-with-the-idp) where you asked for it;
- checks expiry dates, and whether each IdP answers;
- sends the HA backup the account changes it missed.

To run it now and see what it did:

```sh
configctl sso expire_sessions
```

## Network flows

All over HTTPS.

| From             | To                      | For                                                                                      |
|------------------|-------------------------|------------------------------------------------------------------------------------------|
| Firewall         | IdP                     | Login, keys, metadata, checks                                                            |
| Firewall         | `graph.microsoft.com`   | Only with **Follow Entra ID group overage**                                              |
| Users' browsers  | Firewall WebGUI and IdP | Every login, VPN and portal included                                                     |
| IdP              | Firewall WebGUI         | Only for back-channel logout, SCIM, the client JWKS URL and request objects by reference |
| CI jobs, scripts | Firewall WebGUI         | [Token exchange](api.md) and the API                                                     |
