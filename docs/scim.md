# SCIM 2.0 provisioning

Without it, os-sso only learns that someone was revoked when they try to log in - until
then a disabled directory account keeps working here. SCIM inverts that: the IdP pushes
creations, updates and deactivations as they happen, and pre-provisions accounts so they
exist before the first login (which matters as soon as you reference a user in a rule or a
certificate).

## Enabling it

Enable SCIM on any authentication server - OIDC, SAML or JWT. Three fields, all required:
**Enable SCIM provisioning**, a **bearer token**, and the **source IPs** the IdP connects
from. With no source list every request is refused, rather than every source being allowed
to try the token.

Then register the base URL at the IdP:

```text
https://<opnsense>/api/sso/scim
```

One base URL serves every provider: the bearer token is what says which one a request
belongs to, and an account provisioned under one provider is not silently adopted by
another. The provider boundary applies to reads and group membership too: one provider's
token cannot enumerate another provider's users, expose them as group members, or move
them into and out of groups.

Each source gets 600 requests a minute; over that, and after 20 refused tokens in a
minute, the answer is **429** with `Retry-After`, and a source in the second case is not
even compared against the tokens until the minute is over.

An account disabled on the firewall by an administrator stays disabled: SCIM re-enables
only what it (or a refused login) disabled itself, and answers **409** otherwise. A `PUT`
that leaves out `active` leaves the state alone, and a disabled local account is not
adopted. Accounts SCIM had already disabled before this rule are still its to reactivate.

## Upgrading

- SCIM membership changes now return **403** for every group carrying a firewall ACL.
  The IdP will report provisioning errors for groups that SCIM filled previously. Remove
  the group's privileges, or grant access through an explicit group mapping or a default
  group instead.
- Accounts provisioned without an optional `externalId` previously had no provider stamp.
  After upgrading they are absent from that provider's SCIM view, and GET or PATCH by id
  returns **404**; SSO login is unaffected. A client that looks the account up by
  `userName` and POSTs it again, including Entra, adopts it automatically. Clients that
  only PATCH by id must re-provision those users, for example by restarting provisioning
  at the IdP.

## Supported

`/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`, `/Users` (GET/POST/PUT/PATCH/
DELETE, pagination, `count=0` as a total-only probe) and `/Groups` (GET plus PATCH of
membership; POST, PUT and DELETE for a provider allowed to create groups, below).

- `POST /Users` answers **201** when it created the account, **200** when it adopted one
  already carrying the `userName`, **409** on a repeated `externalId`.
- Filters take `eq` on `userName`, `externalId`, `id`, `displayName`, `emails` and
  `active`, combined with `and`, `or` and parentheses.
- Resources carry `meta.created` / `meta.lastModified` (os-sso keeps its own timestamps -
  config.xml has none), the groups the account is in (read-only, the
  ones SCIM may not change included), and a weak **ETag** that `If-Match`
  is honoured against, so a conditional write that lost a race gets **412** instead of
  overwriting a change it never saw.

**Not supported:** bulk, sort, and anything beyond that filter subset - an unsupported
filter is refused rather than silently answered with the wrong set.

## Four absolute refusals

This is a write API into a firewall's account database:

- a **privileged** account (system, uid 0, `admins` member, or holder of an
  escalation-equivalent ACL such as configuration restore) is never touched. Asking to
  deactivate one still answers **403**, but ends the sessions this provider's logins
  opened on it and leaves a `deprovision_skipped` line in the audit log: disable the
  account by hand;
- an account with a **real local password** is never taken over;
- **DELETE deactivates** rather than removes, because a user can own rules, certificates
  and API keys;
- a **group carrying any firewall ACL privileges** takes no membership from SCIM.

By default, groups themselves are never created or deleted either - the client fills the
ones that exist.

## Letting the IdP create groups

Entra's group provisioning and Okta's Push Groups create the groups they push, and log an
error for each one the firewall refuses. **SCIM may create groups**, per authentication
server and off by default, lets them, on these terms:

- a created group has **no privilege at all**: what its members may do stays your
  decision, granted in System > Access > Groups;
- the IdP may rename, replace (`PUT`) or delete **only the groups it created** itself,
  and only while they carry no privilege - once you grant one, the group is yours and
  its membership leaves SCIM's reach like any other privileged group;
- a directory name core does not accept as a group name (`VPN Users`) becomes one it
  does (`VPN_Users`, at most 32 characters); the directory still sees, and finds the
  group by, its own name. A name already taken on the firewall is a **409**.

Which provider created which group is kept under `OPNsense/SSO` in config.xml, so it
follows HA sync like the account records.
