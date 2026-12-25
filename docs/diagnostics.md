# Diagnostics

**System ▸ Access ▸ SSO Diagnostics** shows, for every configured provider:

- the exact URLs to register at the IdP (back- and front-channel logout, the client JWKS,
  the request object URI for JAR by reference, the SCIM base URL when SCIM is on), and each
  provider's direct login link - the way in when its button is
  hidden, and the initiate-login URI an IdP app launcher asks for;
- the effective policy - required groups, auto-creation, group sync, deprovisioning, SCIM,
  session lifetime;
- a **Test** button that talks to the IdP live: discovery + JWKS for OIDC, the metadata
  document for SAML, the JWKS for forward-auth.

It also lists the currently open SSO sessions - each one can be **ended** on the spot, or
all of them at once - and lets you **flush the caches** (discovery, JWKS, SAML metadata,
icons) after changing something at the IdP instead of waiting out a TTL.

Access is gated by its own ACL privilege, *System: Access: SSO Diagnostics*. It changes no
configuration, but it is not read-only: whoever holds it can end anybody's SSO session.

## Dashboard widget

The **SSO** widget (dashboard ▸ add widget) shows the open WebGUI sessions, VPN tunnels and
portal clients, how many logins were refused in the last 24 hours, and the last few
refusals with who, from where and why - read back from the [audit log](#audit-log). A
revocation that found no tunnel shows in red, an IdP that could not be reached to
revalidate sessions in orange, and an IdP the scheduled probe finds
[unreachable](#idp-reachability) in red, with the time it went down. It appears for users holding the *SSO
Diagnostics* privilege and links to that page.

## Expiring credentials

A certificate or client secret that runs out stops every login it carries, on the day
it does. The diagnostics page lists each provider's dated credentials with the days
left, the dashboard widget shows those inside their last month (orange) or past it
(red), and the scheduled sweeper writes a `credential_expiring` / `credential_expired`
line to the [audit log](#audit-log) once a day for each.

| Provider | Credential (`credential=`) | Date read from |
|---|---|---|
| OIDC | `client_secret` | **Client secret expires on** - a secret carries no date, so write the one the IdP showed when it issued it (Entra ID: 6 to 24 months) |
| OIDC | `mtls_certificate` | the mutual-TLS client certificate |
| SAML | `idp_certificate` | the pinned IdP x509 certificate |
| SAML | `idp_certificate_metadata` | the signing certificates the metadata document publishes, as last fetched - no network from the sweeper. While the IdP publishes a healthy certificate next to an expiring one (a rollover), the old one is shown as *being replaced* and not reported |
| SAML | `metadata_signing_certificate`, `sp_certificate` | those certificates |
| JWT | `signer_certificate` | the static key, when it is a certificate (a bare public key has no date) |

## IdP reachability

An IdP the firewall cannot reach stops every SSO login through it, and the local password
is then the way in. So the operator hears of it before somebody needs to sign in, the
scheduled sweeper (every 10 minutes) fetches what a login fetches first:

| Provider | Probed |
|---|---|
| OIDC | the discovery document, then the JWKS it names |
| SAML | the metadata document, when **IdP metadata URL** is set |
| JWT | the JWKS, when **JWKS URL** is set |

A SAML provider configured by hand and a forward-auth provider with a static key log in
without the firewall reaching out, so there is nothing to probe. The probe goes straight
to the network over verified HTTPS with an 8-second timeout. It never reads or writes the
discovery, JWKS or metadata caches, so a cached document cannot hide an outage and a
failed probe cannot change what logins read.

One failed probe is not an outage: a provider is **down** after two in a row. Only the
changes go to the [audit log](#audit-log): `idp_unreachable` once when it goes down,
dated from its first failure, then `idp_recovered` with how long it was down. The
diagnostics page shows each provider's last result next to its URLs, and the dashboard
widget lists the ones that are down. The **Test** button still asks the IdP on the spot.

## Audit log

Security events go to the **audit** log (**System ▸ Log Files ▸ Audit**), next to the
core's own WebGUI logins, as one line each in a fixed shape:

```
os-sso: event=login_success service=vpn provider=keycloak user=alice ip=203.0.113.7
os-sso: event=login_failure protocol=oidc provider=keycloak ip=198.51.100.4 reason="user is not in a required group"
os-sso: event=session_revoked service=portal user=bob provider=keycloak cause=scim_deactivated
```

Event names are stable; values are bare when they are a plain token and quoted
otherwise, and control characters are stripped, so an IdP claim cannot forge a second
line. Empty fields are left out.

The plain `os-sso …` lines meant for troubleshooting go to the **system** log
(**System ▸ Log Files ▸ General**) under the program `os-sso`, whichever process wrote
them. os-sso hands its lines to syslog-ng itself rather than through `syslog(3)`: on
OPNsense, lines a process writes through libc right after one another can be dropped,
and an event must not be lost because core logged something a moment before it.

| Event | Level | Fields | When |
|---|---|---|---|
| `login_success` | notice | `service` (`webgui`, `vpn`, `portal`), `provider`, `user`, `ip`, `zone` | an SSO login opened a door |
| `login_failure` | warning | `protocol`, `provider`, `ip`, `user`, `subject`, `reason` | an OIDC, SAML or JWT login, a token exchange (`api-exchange`) or a VPN device flow (`oidc-device`) was refused; `user` and `subject` when the assertion itself was valid |
| `session_revoked` | notice | `service`, `user`, `provider`, `cause` | a session, portal grant or tunnel was taken back; `cause` is `idp_logout`, `scim_deactivated`, `deprovisioned`, `inactive`, `administrator`, `expired` or `account_disabled`; with revalidation also `idp_revoked`, `idp_subject_changed` or `idp_access_lost` |
| `sessions_ended` | warning | `sessions`, `by` | an administrator ended that many sessions from the diagnostics page |
| `caches_flushed` | notice | `files`, `by` | an administrator dropped the caches from the diagnostics page |
| `revocation_missed` | warning | `service`, `user`, `common_name` | a VPN revocation found no tunnel to kill |
| `elevation_granted` | warning | `user`, `provider`, `groups`, `until` | a step-up login granted elevated groups |
| `elevation_ended` | notice | `user`, `group`, `cause` | an elevation ended: `expired` (the sweeper, or the account's next login) or `user` (ended early from the SSO Elevation page) |
| `api_key_issued` | warning | `user`, `provider`, `subject`, `minutes` | a token exchange handed out an API key |
| `api_key_expired` | notice | `user`, `provider` | the sweeper deleted an exchanged API key |
| `revalidation_failed` | warning | `provider`, `sessions`, `error` | the IdP could not be asked whether it still stands behind sessions (one line per provider and run); nothing was ended |
| `account_deprovisioned` | warning | `provider`, `user`, `sessions_ended` | a refused login disabled the account ("Deprovision on refused login") |
| `account_inactive_disabled` | warning | `provider`, `user`, `last_login`, `days`, `sessions_ended` | the sweeper disabled an account nobody signed in to for its provider's limit ("Disable accounts unused for") |
| `deprovision_skipped` | warning | `provider`, `user`, `reason` (`local_password`, `privileged`), `sessions_ended` | a refused login or a SCIM deactivation left the account as it is; the sessions that provider opened on it were ended |
| `account_reenabled` | notice | `user` | a login re-enabled an account os-sso had disabled |
| `scim_user_created`, `scim_user_reactivated`, `scim_user_deactivated`, `scim_user_renamed` | notice | `provider`, `user` (or `from`/`to`), `active`, `sessions_ended` | the directory changed an account |
| `scim_group_created`, `scim_group_deleted`, `scim_member_added`, `scim_member_removed` | notice | `provider`, `group`, `uid` | the directory changed a group |
| `scim_auth_refused` | warning | `provider`, `reason` (`invalid_token`, `untrusted_source`, `no_source_allowlist`), `ip` | a SCIM request was not let in |
| `account_linked`, `account_unlinked` | warning | `user`, `provider`, `subject`, `replaced`, `by` | an administrator linked an account to an IdP subject, or removed the link |
| `provider_added`, `provider_changed`, `provider_deleted` | warning | `provider`, `type`, `fields`, `by` | an SSO server was changed through `/api/sso/servers` ([API](configuration.md#through-the-api)) |
| `vpn_profile_added`, `vpn_profile_changed`, `vpn_profile_deleted` | warning | `profile`, `enabled`, `provider`, `host`, `fields`, `by` | an OpenVPN web-auth profile was changed; `fields` names what in it |
| `rate_limited` | warning | `action`, `ip`, `requests`, `window` | a source went over a pre-authentication ceiling; once a window, and its refused requests leave no line of their own |
| `provider_issuer_changed` | warning | `provider`, `old`, `new`, `links` | a server with `links` accounts bound to it now names another IdP - edited, or deleted and added again under its name (from the scheduled sweeper). If that is not the same directory moved, remove the links in *SSO Account Links* |
| `credential_expiring` | warning | `provider`, `credential`, `subject`, `expires`, `days_left` | a certificate or client secret ends within 30 days (once a day each, from the scheduled sweeper) - see [Expiring credentials](#expiring-credentials) |
| `credential_expired` | error | the same | it has ended, and with it every login it carries |
| `idp_unreachable` | error | `provider`, `error`, `failures`, `since` | the scheduled probe failed twice in a row: logins through that provider fail - see [IdP reachability](#idp-reachability) |
| `idp_recovered` | notice | `provider`, `down_for` (seconds) | a provider reported down answers again |
| `ha_sync_failed` | error | `peer`, `error` | account changes could not be pushed to the HA backup; they stay pending and the sweeper retries - see [high availability](high-availability.md#account-changes-reach-the-backup-at-once) |

To ship them off the box, add a target under **System ▸ Settings ▸ Logging ▸ Remote** with
the **audit** application selected (a Wazuh agent reading the OPNsense syslog sees them
the same way). The lines carry the program name `audit`; for Wazuh, sibling decoders
pull out the fields a rule needs (one decoder per field, all under the same name):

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

Worth alerting on: a burst of `login_failure` or `rate_limited` from one `ip`, any
`credential_expiring` or `credential_expired`, any `provider_issuer_changed` nobody planned, any `idp_unreachable` or `ha_sync_failed`, any `revocation_missed`, `revalidation_failed` that persists, `scim_auth_refused` with `reason=untrusted_source` (a valid token
used from elsewhere), and `scim_member_added` to a privileged group.
