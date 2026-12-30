# Audit log

One line for each login, refusal, revocation and change. Read it in **System ▸ Log Files ▸
Audit**.

```text
os-sso: event=login_success service=vpn provider=keycloak user=alice ip=203.0.113.7
os-sso: event=session_revoked service=portal user=bob provider=keycloak cause=scim_deactivated
```

Event names are stable, so you can build rules on them. Values with spaces are quoted, and an
IdP cannot forge a line.

## Send it to a SIEM

In **System ▸ Settings ▸ Logging ▸ Remote**, add your collector and select the application
**audit**.

For Wazuh, start from [these decoders](#wazuh-decoders).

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

## All events

### Logins

| Event           | Level   | Fields                                                                                                                            |
|-----------------|---------|-----------------------------------------------------------------------------------------------------------------------------------|
| `login_success` | notice  | `service` (`webgui`, `vpn`, `portal`), `provider`, `user`, `ip`, `zone`                                                           |
| `login_failure` | warning | `protocol` (also `api-exchange`, `oidc-device`), `provider`, `ip`, `reason`; `user` and `subject` when the IdP's answer was valid |
| `rate_limited`  | warning | `action`, `ip`, `requests`, `window`                                                                                              |

### Sessions

| Event                 | Level   | Fields                                 |
|-----------------------|---------|----------------------------------------|
| `session_revoked`     | notice  | `service`, `user`, `provider`, `cause` |
| `sessions_ended`      | warning | `sessions`, `by`                       |
| `revocation_missed`   | warning | `service`, `user`, `common_name`       |
| `revalidation_failed` | warning | `provider`, `sessions`, `error`        |

Values of `cause`: `idp_logout`, `scim_deactivated`, `deprovisioned`, `inactive`,
`administrator`, `expired`, `account_disabled`, `idp_revoked`, `idp_subject_changed`,
`idp_access_lost`.

### Accounts and rights

| Event                                | Level   | Fields                                                                          |
|--------------------------------------|---------|---------------------------------------------------------------------------------|
| `account_deprovisioned`              | warning | `provider`, `user`, `sessions_ended`                                            |
| `account_inactive_disabled`          | warning | `provider`, `user`, `last_login`, `days`, `sessions_ended`                      |
| `deprovision_skipped`                | warning | `provider`, `user`, `reason` (`local_password`, `privileged`), `sessions_ended` |
| `account_reenabled`                  | notice  | `user`                                                                          |
| `account_linked`, `account_unlinked` | warning | `user`, `provider`, `subject`, `replaced`, `by`                                 |
| `elevation_granted`                  | warning | `user`, `provider`, `groups`, `until`                                           |
| `elevation_ended`                    | notice  | `user`, `group`, `cause` (`expired`, `user`)                                    |

### SCIM

| Event                                                                                      | Level   | Fields                                                                                  |
|--------------------------------------------------------------------------------------------|---------|-----------------------------------------------------------------------------------------|
| `scim_user_created`, `scim_user_reactivated`, `scim_user_deactivated`, `scim_user_renamed` | notice  | `provider`, `user` (or `from`, `to`), `active`, `sessions_ended`                        |
| `scim_group_created`, `scim_group_deleted`, `scim_member_added`, `scim_member_removed`     | notice  | `provider`, `group`, `uid`                                                              |
| `scim_auth_refused`                                                                        | warning | `provider`, `reason` (`invalid_token`, `untrusted_source`, `no_source_allowlist`), `ip` |

### API keys

| Event             | Level   | Fields                                         |
|-------------------|---------|------------------------------------------------|
| `api_key_issued`  | warning | `user`, `provider`, `subject`, `minutes`, `ip` |
| `api_key_expired` | notice  | `user`, `provider`                             |

### Configuration

| Event                                                             | Level   | Fields                                                           |
|-------------------------------------------------------------------|---------|------------------------------------------------------------------|
| `provider_added`, `provider_changed`, `provider_deleted`          | warning | `provider`, `type`, `fields`, `by`. Changes made through the API |
| `provider_issuer_changed`                                         | warning | `provider`, `old`, `new`, `links`                                |
| `vpn_profile_added`, `vpn_profile_changed`, `vpn_profile_deleted` | warning | `profile`, `enabled`, `provider`, `host`, `fields`, `by`         |
| `caches_flushed`                                                  | notice  | `files`, `by`                                                    |

### Health

| Event                                       | Level          | Fields                                                      |
|---------------------------------------------|----------------|-------------------------------------------------------------|
| `credential_expiring`, `credential_expired` | warning, error | `provider`, `credential`, `subject`, `expires`, `days_left` |
| `idp_unreachable`                           | error          | `provider`, `error`, `failures`, `since`                    |
| `idp_recovered`                             | notice         | `provider`, `down_for` (seconds)                            |
| `ha_sync_failed`                            | error          | `peer`, `error`                                             |

## Wazuh decoders

They extract the action, the user and the source address:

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
