# Monitoring

Where to see that SSO works, and what the firewall warns you about.

## SSO Diagnostics

**System ▸ Access ▸ SSO Diagnostics** shows, for each server:

- the URLs to register at the IdP;
- who may sign in, and warnings about risky settings;
- whether the IdP answers. **Test** asks it now;
- the open SSO sessions, each with an **End** button.

![SSO Diagnostics](../assets/sso_diagnostics.png)

After a change at the IdP, click **Flush caches**. Access needs the privilege *System: Access:
SSO Diagnostics*, which also allows ending anyone's session.

## Dashboard widget

Add the **SSO** widget to the dashboard to see:

- open WebGUI, VPN and portal sessions;
- logins refused in the last 24 hours, and why;
- IdPs that do not answer;
- secrets and certificates about to expire.

![SSO dashboard widget](../assets/sso_widget.png)

## Expiring secrets and certificates

The firewall warns **30 days** before a secret or certificate ends: in SSO Diagnostics, on the
widget, and once a day in the audit log.

It reads certificate dates itself. A client secret carries no date: write it in **Client secret
expires on**.

## Unreachable IdP

Every 10 minutes, the firewall fetches the discovery document, the metadata or the keys of each
IdP. After two failures in a row it logs `idp_unreachable`, then `idp_recovered` when the IdP
is back.

Servers with no URL to fetch (SAML filled by hand, JWT with a static key) are not checked.

To receive these warnings elsewhere, [forward the audit log](audit-log.md#send-it-to-a-siem).
