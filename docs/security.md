# Security model

What os-sso refuses, and why. The [unit suite](../test/README.md) covers exactly this:
every case is a refusal - the part an end-to-end run never reaches. What is trusted, and the
risks that remain, are in the [threat model](threat-model.md).

## Sessions

Privileges are never stored in the session - the OPNsense ACL resolves them from group
membership on every request. A new session regenerates its ID (anti session-fixation). A
**disabled or expired** account is refused before group sync writes anything - on the
WebGUI, on the VPN, and on the captive portal, which needs no local account but will not
let a revoked one onto the network either.

The WebGUI timeout is *idle*-only; **Maximum session lifetime** is the absolute one, and
applies to the portal client and the VPN tunnel too (capped at 24 h there). It is enforced
by the **os-sso: expire SSO sessions** cron job, which the plugin schedules for itself
every 10 minutes.

### Revalidation with the IdP (OIDC)

A login is the only moment the IdP is asked. An account disabled there, an IdP session
ended by an administrator or a group taken away changes nothing on the firewall unless
the IdP says so - a back-channel logout or SCIM - and not every IdP does, or can reach
the firewall. **Revalidate sessions every (minutes)** makes the firewall ask on its own:
the login's refresh token is kept with the session record, and the same cron job uses it
once the interval has passed (so at a 10-minute granularity).

| The IdP answers | The session |
|---|---|
| a new token, the same subject, a required group still held | carries on (a rotated refresh token is kept) |
| `invalid_grant` - session ended, account disabled or deleted, token revoked | ends: `cause=idp_revoked` |
| an identity naming another subject | ends: `cause=idp_subject_changed` |
| an identity holding none of the **Required groups** | ends: `cause=idp_access_lost` |
| nothing (down, unreachable, `invalid_client`), or no identity or groups because its userinfo or Graph endpoint failed | carries on, `revalidation_failed` in the audit log, asked again next run |

One that hangs is given up on for the rest of the run after a few seconds, so that it does
not hold up the sweeper: its remaining sessions are counted in that event.

An IdP outage never logs anyone out: those are the moments an administrator needs the
firewall. A *login* at such a moment is refused when the provider has **Required groups**,
but it does not count as a refusal of the account: nothing is disabled, and strict group
sync takes nothing away. Group *changes* are not synced by a revalidation - only the loss of access is
acted on; the next login brings the groups up to date. It applies to all three doors.

The IdP has to issue a refresh token: add `offline_access` to the **Scopes** for Entra
ID, Okta or Authentik (Keycloak issues one by default; Google needs
`access_type=offline` and `prompt=consent` as extra parameters). A login without one is
logged and simply not revalidated. The token is kept in the session record (0600, in the
plugin's 0700 state directory, never shown on the diagnostics page) and dropped with it.

## Account binding

An asserted identity binds only to an account os-sso owns or one with no usable local
password - never to one with a real password, and never to a privileged account it did
not create: `root`/system, `admins`, and any account holding - itself or through a group -
a privilege that hands over the firewall (user, group and authentication-server
management, configuration restore and history, factory defaults, firmware, shell access,
Monit (it runs the programs its page names), authorities and certificates (private keys),
the SSO VPN profiles, `page-all`, and
whatever OPNsense 26.7+ marks *unrestricted* in its ACL files). A scrambled password is *not* ownership: that
is the WebGUI's own "no local login" checkbox, which LDAP-backed administrators wear.
Email matching additionally requires a verified address. Neither a login nor SCIM creates
an account or a group named like one of the operating system's own (`www`, `unbound`,
`wheel`, `operator`...): syncing it would rewrite the system one.

Display name and (verified) address are refreshed from the assertion on every login, on
the accounts os-sso owns. Nothing else is: a shell is how an account gets SSH, `expires`
is the operator's own lever, and API keys are separate credentials - none of them is a
directory's to set.

Each account is bound to **one subject per provider**, recorded on first login. A second
subject of the same provider presenting that account's username is refused - the takeover
a mutable username claim would otherwise allow.

**Strict account binding** decides whether a second *provider* may bind alongside, per
server, because nothing in the configuration distinguishes the two shapes it decides
between: one directory behind two authentication servers (the same person arriving over
OIDC and over SAML, where binding alongside is the whole point), and two unrelated
directories, where a user of one presenting a username from the other would inherit their
account and its groups. On - the default for a newly added server - a provider only binds
to an account no other one has claimed, by a previous login *or* by a SCIM push, so an
account a directory pre-provisioned and nobody has logged into yet is already spoken for.
It governs only a first-time match by username or verified email; the durable subject
stamp resolves either way.

Off, or on a server saved before the switch existed (where it reads as off until the
server is saved again), a *privileged* account another provider has claimed is still never
joined on a username or email: that is the account a second IdP whose usernames anyone can
choose would otherwise take over.

Every refusal above can be overridden by the operator, never by the IdP. **System ▸ Access ▸
SSO Account Links** binds an account to one provider's subject (the OIDC `sub`, the SAML
NameID) by hand; the next login of that subject finds the account by its binding, whatever
username it asserts, which is the one match none of the refusals apply to. It is how an
administrator reaches their account through a second provider, or how an account that
changed hands is given to its new owner. A refused login names the verified user and
subject in the audit log (`login_failure`), which is where to read the subject from.
Removing a link ends the sessions that provider opened on the account. Both are logged
(`account_linked`, `account_unlinked`), and the page sits behind its own privilege,
*System: Access: SSO account links*, which os-sso counts as an escalation: a group
holding it is privileged, and is never filled by a directory. An account with *System: Deny
config write* can read these pages and the diagnostics, but every write of os-sso's API
refuses it, as core's own do.

A binding names the server and the subject, not the IdP behind the server. Pointing a
server at another IdP, or adding one under the name of a deleted one, hands the existing
links to whoever that IdP gives those subjects to: give an unrelated directory a server
name of its own. A change under existing links is logged as `provider_issuer_changed`.

A new account gets a uid nothing has pointed at: above every account, every group member
and every os-sso record. Releases up to 2026.11.1 took it from `system/nextuid`, a counter
OPNsense 26.x no longer keeps, and could hand out the uid of an existing local account
([GHSA-wvvw-f723-h7ph](https://github.com/MaximeWewer/os-sso/security/advisories/GHSA-wvvw-f723-h7ph)).
Two accounts on one uid share their group memberships, `admins` included, so os-sso
refuses them - SSO login, SCIM, deprovisioning - and lists them in **SSO Diagnostics**
(and the system log on upgrade). To separate them, note the groups each one should
have, delete the account that should not hold that uid - usually the one os-sso created -
and check the remaining account's groups again, since a delete can drop its uid from
them. The next login or SCIM push recreates the deleted account with a uid of its own.

What os-sso records about an account (ownership, IdP binding, SCIM reference) is kept
against its uid *and* its uuid. OPNsense gives an account created by hand the lowest free
uid, which can be a deleted SSO account's; up to 2026.11.2 that new account inherited the
deleted one's record, so the IdP user behind it signed into the new account. Records now
name their account, and a record left by a deleted one is ignored and dropped. On
upgrade, an account recorded as created by SSO that has a local password is logged as
one to check.

### Unused accounts

Without SCIM, nothing tells the firewall that a person left: the account an SSO login
created stays in `config.xml` with its groups, and whatever hangs off it - API keys, a
VPN client override - stays usable. Revalidation only reaches sessions that are open.
**Disable accounts unused for** *N* days lets the scheduled sweeper disable the accounts
nobody has signed in to through SSO for that long. The **SSO Account Links** page shows
each account's last SSO login.

It is narrow on purpose:

- only accounts os-sso created at a login - never one created or linked by hand, one
  with a local password, or a SCIM-provisioned one (there the directory decides);
- an account bound to several providers only when every one of them sets a limit, and
  the largest applies;
- an account the sweeper finds no record for starts its clock then (the feature just
  turned on, or the account was created on the other HA node);
- nothing on a CARP backup, which takes no logins and would read everybody as unused.

The account is disabled, not deleted, with the same mark as a deprovisioning: if the IdP
still lets the person in, their next login enables it again. Each one is logged
(`account_inactive_disabled`). The last-login record lives in `/var/db/os-sso`, not in
`config.xml`: one revision per login would push the changes worth rolling back out of
the configuration history.

## Groups

An OPNsense group carrying **any ACL privilege** only ever gains members through an
explicit operator mapping or default group; the 1:1 name fallback and SCIM refuse it.
That avoids treating a presently narrow page privilege as harmless directory data and
silently widening access later when OPNsense changes the ACL. **Strict group sync**
revokes only what os-sso granted, never a hand-assigned group, never the last member of
an escalation-equivalent group. Off, it is purely additive.

What os-sso grants is recorded on the account in both modes, so turning strict sync on
later takes back what additive logins had granted and the IdP no longer asserts. The
record belongs to the account, not to the provider: with several providers on one
account, a strict one takes back what the others granted and it does not assert itself.
**Up to 2026.12.1, additive grants were not recorded.** Those memberships look like the
operator's own and are left alone: review them once by hand.
*SSO Diagnostics* lists the SSO accounts that are in an elevated group without a step-up.

### Step-up elevation

OPNsense decides what a page needs from group membership alone, and has no hook to ask
for more on one page. So a recent MFA is required through the groups themselves:
**Elevated groups (step-up)** on an OIDC or SAML provider lists the groups an ordinary
login never grants. Only a **step-up login** does - a new authentication (`prompt=login` and
`max_age` / `ForceAuthn`, at most 5 minutes old) at the **Step-up authentication context** (`acr`
values / `AuthnContextClassRef`, e.g. a Keycloak level of authentication that requires
OTP) - and only for the **Elevation time** (15 minutes by default). The session sweeper
then takes them away again (up to 10 minutes late: it runs every 10 minutes, and does this
before it waits on any IdP), and so does the account's next login.

- Users step up from **System ▸ Access ▸ SSO Elevation**, which lists the providers they
  can step up with, what they hold and until when, and can end it early. The page sits
  behind *System: Access: SSO elevation*: give it to the group of users who may step up.
  It grants nothing by itself.
- The elevated group still has to come from the **Group mapping** or the **Default
  groups**: elevation decides *when*, not *which*.
- A group elevated on one provider is elevated for all of them, JWT forward-auth and SCIM
  included: a provider that maps it without listing it does not grant it, and takes back
  what it had granted before. Only the providers that list it can step up into it.
- A step-up elevates the account that started it: if the IdP signs in someone else,
  the login is refused and nobody is elevated. Started from the login page, it elevates
  whoever signs in.
- Membership belongs to the account: while elevated, every session of it has the group.
- A membership the operator gave by hand is never touched, and needs no step-up: *SSO
  Diagnostics* lists the SSO accounts that hold one. One os-sso granted before the
  group was marked elevated is taken away at the next ordinary login, or becomes an
  elevation at the next step-up.
- With no step-up context, the step-up is only a fresh authentication; requiring MFA is
  then the IdP's own policy (Entra ID Conditional Access, say).
- Every elevation writes config.xml twice (granted, ended), and both are in the audit
  log (`elevation_granted`, `elevation_ended`). Keep a break-glass local administrator:
  an account whose only admin rights are elevated has none between two step-ups.

## Protocols

OIDC validates `iss`/`sub`/`aud`/`azp`/`nonce`/`exp`/`iat`, requires the stable `sub` to
be a non-empty OIDC identifier, binds `at_hash` to the access token and requires an
asymmetric signature; SAML verifies the assertion signature and is replay-protected
(single-use request id plus a consumed-assertion cache, kept for as long as each
assertion is valid).

The authorization response must name the IdP the user was sent to (RFC 9207 `iss`, which
closes the mix-up attack between providers), and a token declaring another kind in its
`typ` header (RFC 8725) is refused where it does not belong - a logout token is never an
ID token, nor a DPoP proof a forward-auth login. Optionally, the request travels signed
by the client (JAR), the response comes back signed by the IdP (JARM, and an unsigned one
is then refused), and the authorization code and the access token are bound to a
per-login key (DPoP, with `dpop_jkt`) so that neither is of use to whoever intercepts it.

What the IdP is *asked* for is also *checked* on return - `max_age` against `auth_time`
(SAML: `AuthnInstant`), the required `acr` against the returned one - because requesting an
MFA context is voluntary per the spec, so only the answer proves anything.

The client can authenticate to the token endpoint with no shared secret at all
(`private_key_jwt`, mutual TLS), and the pre-auth endpoints are rate limited per source
(per /64 in IPv6). A login endpoint only answers a request the browser reports as a
top-level navigation, so a third-party page cannot start one - or, on the forward-auth
path where the proxy adds the token to whatever goes through it, complete one - from an
`<img>` tag.

## The Base URL

**Base URL** matters more than it looks: every URL the IdP is given is built from it, and
the fallback would trust the request `Host`. An IdP doing wildcard redirect matching plus a
forged `Host` header is how an authorization code ends up somewhere else. Mind a reverse
proxy or port-forward; the form shows the exact redirect/ACS URL to copy into the IdP.

## Revocation reaches all three doors

A back-channel or front-channel logout, a SAML Single Logout, a SCIM `active: false`,
"deprovision on refused login" and the *End* button on the diagnostics page all act on
the same record of what os-sso granted - so they end the WebGUI session, disconnect the
captive-portal client from the network, and drop the OpenVPN tunnels of that common
name, rather than only the first of the three.

A deprovisioning is also **undone** by the login that disproves it: put the account back
in the required group at the IdP and the next login re-enables it, on all three doors,
rather than leaving somebody to tick the box back by hand. Only a refusal os-sso itself
issued is undone - it stamps the accounts it disables, and drops that stamp the moment it
sees one enabled again, so the operator's own *disabled* checkbox and `expires` date are
never overruled.

A privileged account, or one with a local password, is never disabled from outside: a bad
group edit at the IdP must not lock the firewall's administrators out. What the refusing
provider's logins had opened on it does end, and `deprovision_skipped` in the audit log
says that the account itself is left for you to disable.

## Credentials and break-glass

`client_secret`, client keys and SP keys live in `config.xml` like other OPNsense
credentials (LDAP bind passwords and the like) and are never written to logs.

The local password (+ native TOTP) always stays active as a **break-glass** path: keep at
least one local admin.

For a managed OpenVPN profile, os-sso owns the instance's deferred-auth directive. Saving
the instance in the OpenVPN form drops it from `config.xml` (the form only knows its own
options), so os-sso puts it back right after every configuration save, and again in the
OpenVPN configure hook before core generates runtime configuration. The first one matters:
a start/restart from the Services page skips the configure hook, and would otherwise bring
an instance saved but not applied back up on its client certificate alone. An instance
whose profile is disabled or deleted keeps the directive and refuses logins until it is
[taken off SSO](services.md#taking-an-instance-off-sso). Apply reports
invalid or conflicting selections instead of silently weakening authentication.
New VPN logins fail when the plugin or IdP is unavailable. Existing tunnels can continue
with a still-valid OpenVPN auth token until their recorded os-sso session is revoked or
reaches its configured maximum lifetime.

[SCIM](scim.md) needs a bearer token **and** a source-address allowlist, and refuses on the
same principles as the login path. A provider may create groups only when explicitly
allowed to, and those start with no privilege: what a group may do on the firewall stays
an operator decision.
