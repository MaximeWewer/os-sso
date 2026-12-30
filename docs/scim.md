# SCIM 2.0

With SCIM, the IdP creates, updates and disables firewall accounts itself. A user disabled
there loses the firewall right away, open sessions included.

## Turn it on

1. On any server in **System ▸ Access ▸ Servers**, fill:

   | Field                    | Value                                                         |
   |--------------------------|---------------------------------------------------------------|
   | Enable SCIM provisioning | on                                                            |
   | SCIM bearer token        | A long random value: `openssl rand -base64 32`                |
   | SCIM source IPs/CIDRs    | The addresses your IdP connects from. Empty refuses everyone. |

   ![SCIM fields of a server](../assets/scim_settings.png)

2. At the IdP, register the URL and the token. The same URL serves every server; the token says
   which one is meant:

   ```text
   https://<opnsense>/api/sso/scim
   ```

3. Check it from an allowed address:

   ```sh
   curl -H "Authorization: Bearer $TOKEN" https://fw.example.com/api/sso/scim/Users?count=0
   ```

## What SCIM can and cannot do

| Object                    | Can                                                    | Cannot                                                                                  |
|---------------------------|--------------------------------------------------------|-----------------------------------------------------------------------------------------|
| Accounts                  | Create, rename, disable, enable again what it disabled | Touch a privileged account, one with a local password, or one an administrator disabled |
| Accounts, on `DELETE`     | Disable                                                | Remove: the user may own rules, certificates or keys                                    |
| Groups without privileges | Add and remove members                                 | -                                                                                       |
| Groups with privileges    | -                                                      | Change members: use a [group mapping](configuration.md#groups)                          |

Each token only sees the accounts of its own server.

### When a privileged user leaves

SCIM answers 403 and ends the sessions that server opened, but the account stays. Disable it by
hand. The audit log shows `deprovision_skipped`.

## Let the IdP create groups

Entra ID and Okta create the groups they push. Turn on **SCIM may create groups** to accept
them:

- a new group has **no privilege**; you grant them in **System ▸ Access ▸ Groups**;
- the IdP can rename or delete only the groups it created, and only while they have no
  privilege;
- names are adapted: `VPN Users` becomes `VPN_Users`, 32 characters at most.

## Error codes

| Code                        | Cause                                                                                                         |
|-----------------------------|---------------------------------------------------------------------------------------------------------------|
| 401 on every call           | Wrong token, or the source address is not allowed. See `scim_auth_refused` in the audit log                   |
| 403 on one account or group | It is privileged, or has a local password                                                                     |
| 404 on a known account      | It belongs to another server, or was created before SCIM recorded its owner. Provision it again with a `POST` |
| 409                         | The name or `externalId` is taken, or an administrator disabled the account                                   |
| 412                         | The object changed since the IdP read it                                                                      |
| 429                         | More than 600 requests a minute, or 20 wrong tokens. Wait for `Retry-After`                                   |

## Supported operations

| Endpoint                                               | Methods                                                  |
|--------------------------------------------------------|----------------------------------------------------------|
| `/Users`                                               | GET, POST, PUT, PATCH, DELETE                            |
| `/Groups`                                              | GET, PATCH; POST, PUT, DELETE when groups may be created |
| `/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas` | GET                                                      |

Filters: `eq` on `userName`, `externalId`, `id`, `displayName`, `emails` and `active`, with
`and`, `or` and parentheses. Pagination and ETags work. Bulk and sort do not.
