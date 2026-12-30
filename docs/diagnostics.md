# Diagnostics

**System ▸ Access ▸ SSO Diagnostics** is the first place to look. It shows, for each server:

- the URLs to register at the IdP;
- who may sign in, and warnings about risky settings;
- whether the IdP answers. **Test** asks it now;
- the open SSO sessions, each with an **End** button.

![SSO Diagnostics](../assets/sso_diagnostics.png)

After a change at the IdP, click **Flush caches**. Access needs the privilege *System: Access:
SSO Diagnostics*, which also allows ending anyone's session.

## Troubleshooting

The login page never says why a login was refused. The **audit log** does: **System ▸ Log Files
▸ Audit**, search for `login_failure`.

```text
os-sso: event=login_failure protocol=oidc provider=keycloak user=bob ip=198.51.100.4 reason="SSO: 'bob' is in none of the groups required by this provider"
```

| `reason` contains                                       | Do this                                                                                                                  |
|---------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------|
| `is in none of the groups required`                     | The user is not in a **Required groups** group, or the IdP sends no groups. Check the [groups claim](oidc.md#providers). |
| `auto-creation is disabled`                             | Create the account, or turn on **Automatic user creation**.                                                              |
| `collides with an existing local account`               | An account with a password has that name. [Link it](security.md#link-an-account-by-hand), or rename it.                  |
| `refusing to bind to privileged local account`          | os-sso never takes over an administrator by name. [Link it](security.md#link-an-account-by-hand).                        |
| `is claimed by provider`                                | Another server owns the account. Link it, or turn **Strict account binding** off if both serve the same directory.       |
| `is already bound to another` subject                   | The username changed hands at the IdP. If that is right, link the new subject.                                           |
| `does not assert it as verified`                        | The username claim is `email`: have the IdP send `email_verified: true`, or use `preferred_username`.                    |
| `is missing, disabled or expired`                       | Enable the local account, or check its expiry date.                                                                      |
| `is not enabled for webgui logins` (or `vpn`, `portal`) | Add the service to **Applies to**.                                                                                       |
| `discovery issuer does not match`                       | Copy the issuer from the discovery document, trailing slash included.                                                    |
| `state mismatch`                                        | The login was started on another host name, or took too long. Open the WebGUI on its **Base URL**.                       |
| `signature algorithm is not allowed`                    | The IdP signs with `PS256` or a shared secret. Switch it to `RS256`.                                                     |
| `outside the portal access hours`                       | See [Portal time by group](services.md#time-and-access-hours).                                                           |
| `no API rule of`                                        | No [API rule](api.md#set-it-up) matches the token's claims.                                                              |

### OpenVPN

| Symptom                                                                | Cause                                                                                                                         |
|------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------|
| Refused at once, `client has no webauth capability` in the OpenVPN log | The client cannot open a browser. Use another client, or the [device flow](openvpn.md#clients-without-a-browser-device-flow). |
| `client/browser ip mismatch`                                           | The browser reached the firewall from another address than the VPN client (IPv6 and IPv4, or another NAT).                    |
| `username mismatch`, `certificate mismatch`                            | See [Who may use which tunnel](openvpn.md#who-may-use-which-tunnel).                                                          |

**Logout ends on an IdP error page?** Register the [post-logout redirect](oidc.md#at-the-idp).

More detail is in **System ▸ Log Files ▸ General**, program `os-sso`.

## Dashboard widget

Add the **SSO** widget to the dashboard to see:

- open WebGUI, VPN and portal sessions;
- logins refused in the last 24 hours, and why;
- IdPs that do not answer;
- secrets and certificates about to expire.

![SSO dashboard widget](../assets/sso_widget.png)

## Expiring credentials

The firewall warns **30 days** before a secret or certificate ends: in SSO Diagnostics, on the
widget, and once a day in the audit log.

It reads certificate dates itself. A client secret carries no date: write it in **Client secret
expires on**.

## IdP reachability

Every 10 minutes, the firewall fetches the discovery document, the metadata or the keys of each
IdP. After two failures in a row it logs `idp_unreachable`, then `idp_recovered` when the IdP
is back.

Servers with no URL to fetch (SAML filled by hand, JWT with a static key) are not checked.

## Alerts worth setting

| Event                                                          | Why                                               |
|----------------------------------------------------------------|---------------------------------------------------|
| `idp_unreachable`, `credential_expiring`, `credential_expired` | SSO logins stop, or soon will                     |
| Many `login_failure` or `rate_limited` from one `ip`           | Someone is trying                                 |
| `revocation_missed`                                            | A VPN tunnel may still be open after a revocation |
| `ha_sync_failed`                                               | The backup has outdated accounts                  |
| `provider_issuer_changed` that nobody planned                  | A server now trusts another IdP                   |
| `scim_auth_refused` with `reason=untrusted_source`             | A valid token is used from elsewhere              |
| `elevation_granted`, `api_key_issued`, `account_linked`        | Privileged access was given                       |
| `revalidation_failed`, repeated                                | Sessions are no longer checked                    |

## Audit log

One line per event, with stable names. Values with spaces are quoted, and an IdP cannot forge a
line.

```text
os-sso: event=login_success service=vpn provider=keycloak user=alice ip=203.0.113.7
os-sso: event=session_revoked service=portal user=bob provider=keycloak cause=scim_deactivated
```

**Send it to a SIEM:** **System ▸ Settings ▸ Logging ▸ Remote**, application **audit**.

### All events and their fields

| Event                                                                                      | Level          | Fields                                                                                                                            |
|--------------------------------------------------------------------------------------------|----------------|-----------------------------------------------------------------------------------------------------------------------------------|
| `login_success`                                                                            | notice         | `service` (`webgui`, `vpn`, `portal`), `provider`, `user`, `ip`, `zone`                                                           |
| `login_failure`                                                                            | warning        | `protocol` (also `api-exchange`, `oidc-device`), `provider`, `ip`, `reason`; `user` and `subject` when the IdP's answer was valid |
| `session_revoked`                                                                          | notice         | `service`, `user`, `provider`, `cause` (below)                                                                                    |
| `sessions_ended`                                                                           | warning        | `sessions`, `by`                                                                                                                  |
| `caches_flushed`                                                                           | notice         | `files`, `by`                                                                                                                     |
| `revocation_missed`                                                                        | warning        | `service`, `user`, `common_name`                                                                                                  |
| `revalidation_failed`                                                                      | warning        | `provider`, `sessions`, `error`                                                                                                   |
| `elevation_granted`                                                                        | warning        | `user`, `provider`, `groups`, `until`                                                                                             |
| `elevation_ended`                                                                          | notice         | `user`, `group`, `cause` (`expired`, `user`)                                                                                      |
| `api_key_issued`                                                                           | warning        | `user`, `provider`, `subject`, `minutes`, `ip`                                                                                    |
| `api_key_expired`                                                                          | notice         | `user`, `provider`                                                                                                                |
| `account_deprovisioned`                                                                    | warning        | `provider`, `user`, `sessions_ended`                                                                                              |
| `account_inactive_disabled`                                                                | warning        | `provider`, `user`, `last_login`, `days`, `sessions_ended`                                                                        |
| `deprovision_skipped`                                                                      | warning        | `provider`, `user`, `reason` (`local_password`, `privileged`), `sessions_ended`                                                   |
| `account_reenabled`                                                                        | notice         | `user`                                                                                                                            |
| `account_linked`, `account_unlinked`                                                       | warning        | `user`, `provider`, `subject`, `replaced`, `by`                                                                                   |
| `scim_user_created`, `scim_user_reactivated`, `scim_user_deactivated`, `scim_user_renamed` | notice         | `provider`, `user` (or `from`, `to`), `active`, `sessions_ended`                                                                  |
| `scim_group_created`, `scim_group_deleted`, `scim_member_added`, `scim_member_removed`     | notice         | `provider`, `group`, `uid`                                                                                                        |
| `scim_auth_refused`                                                                        | warning        | `provider`, `reason` (`invalid_token`, `untrusted_source`, `no_source_allowlist`), `ip`                                           |
| `provider_added`, `provider_changed`, `provider_deleted`                                   | warning        | `provider`, `type`, `fields`, `by`. Changes made through the API                                                                  |
| `provider_issuer_changed`                                                                  | warning        | `provider`, `old`, `new`, `links`                                                                                                 |
| `vpn_profile_added`, `vpn_profile_changed`, `vpn_profile_deleted`                          | warning        | `profile`, `enabled`, `provider`, `host`, `fields`, `by`                                                                          |
| `rate_limited`                                                                             | warning        | `action`, `ip`, `requests`, `window`                                                                                              |
| `credential_expiring`, `credential_expired`                                                | warning, error | `provider`, `credential`, `subject`, `expires`, `days_left`                                                                       |
| `idp_unreachable`                                                                          | error          | `provider`, `error`, `failures`, `since`                                                                                          |
| `idp_recovered`                                                                            | notice         | `provider`, `down_for` (seconds)                                                                                                  |
| `ha_sync_failed`                                                                           | error          | `peer`, `error`                                                                                                                   |

`cause` of `session_revoked`: `idp_logout`, `scim_deactivated`, `deprovisioned`, `inactive`,
`administrator`, `expired`, `account_disabled`, `idp_revoked`, `idp_subject_changed`,
`idp_access_lost`.

### Wazuh decoders

```xml
<decoder name="os-sso">
  <program_name>audit</program_name>
  <prematch>^os-sso: event=</prematch>
</decoder>
<decoder name="os-sso-fields">
  <parent>os-sso</parent>
  <regex>event=(\S+)</regex>
  <order>action</order>
</decoder>
<decoder name="os-sso-fields">
  <parent>os-sso</parent>
  <regex> user=(\S+)</regex>
  <order>dstuser</order>
</decoder>
<decoder name="os-sso-fields">
  <parent>os-sso</parent>
  <regex> ip=(\S+)</regex>
  <order>srcip</order>
</decoder>
```
