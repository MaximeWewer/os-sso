# WebGUI, Captive Portal, OpenVPN

Where an SSO login lands, and what each door needs. A provider's **Applies to** says which
of the three it serves; empty means all three.

## WebGUI

Each configured OIDC/SAML/JWT server adds a **“Login with …”** button to the firewall
login page. Users click it, authenticate at the IdP, and land in the WebGUI with
privileges from their mapped groups.

**Hide login button** keeps a WebGUI provider off the page while its login endpoint stays
open, for a provider users reach another way: a bookmark or an IdP app launcher pointing
at its **Login (direct link)** from the diagnostics page, IdP-initiated SAML, or a JWT
proxy that starts the login itself (see
[JWT forward-auth](jwt.md#proxies-that-start-the-login-themselves)). Unticking `webgui`
in **Applies to** is not the same thing: that refuses those logins too.

A provider whose **Applies to** does not list `webgui` gets no button - and its login
endpoint refuses a WebGUI login, which is the half that matters: the button is only the
part an attacker does not need.

### Sign in with an e-mail address

When several IdPs serve different organisations - an MSP, a group of companies, staff and
contractors - list the domains each one serves in its **E-mail domains**. The WebGUI login
page, and the bundled captive-portal template, then show one e-mail box above the
buttons: the domain of the address typed there picks the provider (a subdomain counts:
`eu.corp.example` goes to the provider listing `corp.example`, unless another lists
`eu.corp.example` itself), and an OpenID Connect IdP receives the address as `login_hint`
so the person does not type it twice. SAML has no standard way to pass it on.

The box only chooses where the browser goes. Who may sign in is still decided by that
provider, on the identity its IdP asserts: typing someone else's address leads to their
IdP's login page and nowhere further. It works with **Hide login button**, to replace a
wall of buttons with the box, and follows **Applies to**: a portal-only provider's
domains do not route WebGUI logins. JWT forward-auth is started by its proxy, so it takes
no part. A domain listed by two providers for the same door goes to one of them only -
the most specific listing, then the server configured first - and SSO Diagnostics says
so. Anyone can learn which domains are configured by trying them, as with the buttons.

A login link opened by someone **already signed in** (a dashboard tile, a bookmark, an IdP
app launcher) does not start a second login: it lands where the login would have - the
page the link asks for (`url=`), else the provider's **Default landing URL**, else the
dashboard. A VPN or portal login link, or a request the browser does not report as a
top-level navigation, is still refused.

## Captive Portal

1. Add the OIDC/SAML server.
2. **Services ▸ Captive Portal ▸ Administration**: in the zone, add that server under
   *Authentication* (optionally set an enforce-group).
3. Build the bundled portal template and upload it:

   ```sh
   configctl sso build_cp_template     # prints /tmp/os-sso-cp-template.zip
   ```

   Upload that zip under *Templates* and select it on the zone. The page shows one button
   per SSO provider and keeps the standard username/password form. Mind the core naming
   rule: a template *name* may not contain a hyphen (letters, digits, `.`, `,`, `_` and
   spaces only).

   In the lab, `test/vagrant/setup-cp.sh` does the whole thing - zone, template, render,
   unpack, start - and documents the ordering the UI normally handles.
4. Make sure the zone lets unauthenticated clients reach the firewall WebGUI and the IdP
   (zone *allowed addresses* / pre-auth) so the login can complete.

A user who signs in through SSO gets their device authorized in that portal zone. If that
grant cannot be written down, the authorization is taken straight back and the login
refused: the record is the only handle a back-channel logout, a SCIM deactivation, the
session sweeper or the *End* button has on a portal client, so an access nothing has a
record of is one nothing can revoke.

The "connected" page then bounces them to wherever they were originally headed, which is
an arbitrary external site by design - that is what a captive portal does. The URL is
validated for shape only (no other scheme, no protocol-relative host, no userinfo), never
against an allowlist, so treat `/api/sso/{oidc,saml}/{callback,acs}?cpurl=…` as an
intentional redirector. It carries nothing with it: the page is sent `no-referrer` so the
callback URL - which holds the authorization code and state - never reaches the
destination.

### Time and access hours

The IdP can decide how long a client stays and when it may come in, per provider:

- **Portal time by group** - rules by IdP group, comma separated, first match wins:

  ```
  guests:2h, contractors:8h@08:00-19:00/mon-fri, night:10h@22:00-07:00, *:1d
  ```

  A rule is `<group or *>:<duration>[@HH:MM-HH:MM[/days]]`. Durations take `s`, `m`, `h`
  or `d` (a bare number is minutes, like the zone's own timeouts). The window is in the
  firewall's time zone and may cross midnight (it then belongs to the day it starts on);
  days are `mon`..`sun`, as a range or a list (`mon-fri`, `sat,sun`).
- **Portal duration claim** - a claim or attribute holding a number of seconds, the way a
  RADIUS server sends Session-Timeout.

Outside the matching rule's window the login is refused (`login_failure` in the audit log,
"outside the portal access hours"). Otherwise the client gets the shortest of the rule's
duration, the claim and what is left of the window, and the portal enforces it itself:
the time goes in as the session's timeout, as a RADIUS Session-Timeout does, and the
portal's background process drops the client when it runs out. With no rule matching and
no claim, only the zone's own hard and idle timeouts apply.

## OpenVPN (deferred web-auth)

OpenVPN 2.6+ “pending auth” lets the client authenticate in a browser:

1. The client connects and is shown a `WEB_AUTH` URL.
2. It opens the URL, which first asks whether the user started this connection and shows
   the client's address; one click on **Yes, sign in and connect** goes on to the IdP
   (passkey/MFA there).
3. The tunnel comes up once the login succeeds.

The confirmation is what stops the link alone from approving a tunnel. Someone holding a
valid client certificate could otherwise connect under another user's name and send them
the link: from the same public address, and with an IdP session already open, the
victim's click let the stranger's tunnel up without a prompt.

Configure it under **System ▸ Access ▸ SSO VPN web-auth**. A **profile** defines one SSO
policy and can protect one or more OpenVPN servers: select the enabled server instances,
protocol, the authentication server (picked from the configured OIDC/SAML servers), the
host the client's browser opens, and the web-auth timeout. **Apply** writes
`/usr/local/etc/sso/vpn.conf`, installs the deferred-auth directives in every selected
instance and asks core to regenerate them. No manual custom option or SSH edit is
required.

Every selected OpenVPN instance must be an enabled **server** and its **Authentication**
field must be empty: os-sso supplies that authentication hook. OPNsense core consequently
requires client-certificate verification to remain enabled. That gives the connection two
independent factors: a device certificate and the browser login (including the IdP's MFA or
passkey). os-sso also adds `auth-user-pass-optional`, so a web-auth-capable client need not
send a reusable password.

Set **Auth Token Lifetime** on the OpenVPN instance if an established client should pass an
OpenVPN-generated token on later TLS renegotiations instead of opening the browser again.
The token is checked locally by OpenVPN; Keycloak logout, SCIM deactivation and the os-sso
maximum session lifetime can still terminate the recorded tunnel. In an HA pair, use the
same **Auth Token secret** on both nodes if tokens must survive a failover.

### Clients without a browser (device flow)

A headless client - a server, a router, an SSH session - has nothing to open a
`WEB_AUTH` URL with. Tick **Device flow for clients without a browser** on the profile
(OpenID Connect providers only), allow the *OAuth 2.0 Device Authorization Grant* on the
IdP client (Keycloak: client ▸ *Capability config* ▸ *OAuth 2.0 Device Authorization
Grant*; the firewall asks as the same confidential client), and start the client with:

```
setenv IV_SSO crtext
```

The client then logs, through OpenVPN's challenge text (`CR_TEXT`), a page and a code:

```
Sign in at https://idp.example.org/device?user_code=WDJB-MJHT on any device and confirm the code WDJB-MJHT.
```

The user opens it on a phone or a laptop, signs in (MFA and all) and approves; the
firewall, which polls the IdP in the background, brings the tunnel up - nothing to type
back on the client. A refusal at the IdP refuses the tunnel at once; no answer before the
web-auth timeout refuses it then. The OpenVPN 2.6+ CLI shows the text at `--verb 4`, or as
`>INFOMSG:CR_TEXT` on its management interface for a wrapper to display.

The same checks as a browser login apply - the provider's service scope and required
groups, the account mapping, **Require the username to match**, the session record that
revocation and the sweeper act on - except one: the browser-address check, since there is
no browser on the client's address. What stands in for it is the device code: single use,
valid for the web-auth timeout at most, and shown only to the client that connected. A
client that advertises `webauth` keeps the browser path even when the profile offers the
device flow; one that advertises neither is refused. Refusals are in the audit log as
`login_failure` with `protocol=oidc-device`.

OpenVPN serves nobody else while the firewall asks for the code, so the IdP has 3 seconds
to answer. One that does not is not asked again for a minute: device-flow logins at it are
refused at once meanwhile, and everybody else's traffic is left alone.

**A code can be passed on.** Whoever starts a connection gets a genuine link to your IdP,
and can send it to somebody else: if that person approves, the sender's tunnel comes up
under their name. Nothing on the firewall can tell the two apart - this is how the device
grant works, whatever the product. So keep it for the profiles that need it, and:

- require a client certificate on the instance, so that only your own devices can ask for
  a code;
- keep **Required groups** as narrow as the use: service operators, not everybody;
- tell the users concerned to approve only a code their own client is showing at that
  moment, never one received by mail or chat.

### Configuration-save runtime repair

After each configuration event, os-sso first restores its saved OpenVPN directives,
then inspects the generated config of each running, valid managed instance. A running
instance missing its expected verifier is restarted individually and checked again.
If the repair fails, the unsafe instance is stopped and the failure is logged. Stopped
and unrelated instances are not started; invalid selections do not prevent valid ones
from being checked. Healthy instances are left alone, including an ordinary form save
that temporarily removed the saved directives. No daemon or package lifecycle hook is
required. This repair follows the asynchronous configuration event; it is not a
synchronous pre-start barrier.

### Existing manually wired profiles

Profiles created before managed instances were introduced keep their instance field empty
and continue to use their existing manual directive:

```text
auth-user-pass-verify "/usr/local/opnsense/scripts/OPNsense/SSO/auth-user-pass-verify.sh staff" via-file
```

Select an instance and apply the profile to move it under plugin management. The plugin
then owns that directive and `auth-user-pass-optional`.

### Taking an instance off SSO

Disabling, deleting or moving a profile does not open its old instance: with
**Authentication** empty, only the client certificate would be left. The directives stay,
every new login on that instance is refused, and **Apply** says so. Then either:

- select the instance in another enabled profile, which takes it over;
- set **Authentication** on it under **VPN ▸ OpenVPN ▸ Instances**: os-sso removes its
  directives when that is saved;
- save it there with **Authentication** left empty, to accept the certificate alone. Any
  later save of an instance in that form does the same while no enabled profile covers it.

### Managed hook reconciliation

OPNsense's OpenVPN form only knows its built-in option list, so saving an instance can
discard plugin-owned directives. os-sso repairs them immediately before every normal
OpenVPN **Apply** through the existing core configure hook. Applying an os-sso profile
also reconciles the selected instances and asks core to regenerate OpenVPN configuration
only when a managed directive changed. Invalid or conflicting selections are reported,
left untouched and logged without preventing independent valid instances from being
reconciled.

> **Mind the username.** OpenVPN takes it from the client and never revisits it on a
> deferred-auth path: the browser login decides *whether* the tunnel comes up, not *whose*
> it is. **Require the username to match** is therefore enabled by default and refuses
> an empty username as well as a mismatch. Turn it off only when the server never uses
> the username for `username-as-common-name`, a `client-config-dir`, per-user rules,
> addressing or revocation, and clients intentionally send a throwaway value. Both names
> are logged on the firewall when that compatibility mode is used.

**Strict User/CN Matching** on the OpenVPN instance is honoured: the client certificate's
common name has to be the account that signs in, and the username the client sent. Leave
it off and a certificate only proves that the device was given one: anyone who can sign in
may use it. On a manually wired instance, add `strict-cn=1` (or `strict-cn=2` to ignore
case) after the profile name.

A revocation (back-channel logout, SCIM deactivation, the diagnostics page) kills the
tunnel by the username the client sent and by its certificate's common name, since
OpenVPN knows it by one or the other depending on `username-as-common-name`. When neither
finds a tunnel, the firewall logs it rather than reporting the revocation as done.

The browser login has to be completed at the profile's own provider, from the VPN
client's IP address: the login link is in the client's hands, and a login at any other
SSO provider configured on the firewall is refused. The address is compared as is, IPv6
included, so a dual-stack client has to reach the WebGUI over the same address family
(and through the same NAT) as the tunnel.

Use a web-auth-capable client (OpenVPN Connect, OpenVPN 3 Linux) - see
[`test/vpn-client/README.md`](../test/vpn-client/README.md). With web-auth disabled the
script denies the connection rather than deferring it. What the client sees:

```text
AUTH_PENDING received, extending handshake timeout from 60s to 240s
Info command was pushed by server ('WEB_AUTH::https://vpn.example.com/api/sso/oidc/login?provider=keycloak&vpn=48e5ef74…')
   ... the user authenticates in the browser ...
Initialization Sequence Completed
```

and on the firewall: `os-sso vpn: authorized tunnel for 'kctest' from 10.0.2.2`.

## Logout

The WebGUI's **Logout** menu item needs the *Lobby: Logout* privilege
(`page-system-sso-logout`). Groups with *All pages* have it, and installing or upgrading
gives it to every group and user that has core's own Logout privilege; a group created
later needs it added, or its members see no Logout item - see [Install](install.md).

The WebGUI **Logout** button performs Single Logout: it ends the IdP session for OIDC
(`end_session_endpoint`) and SAML, and falls back to the normal local logout for password
sessions. Register at your IdP:

- OIDC post-logout redirect: `https://<opnsense>/api/sso/oidc/loggedout`
- SAML logout service: `https://<opnsense>/api/sso/saml/slo?provider=<name>`

Both bring the browser back through a short "signed out" page that sends no `Referer`,
then on to the login page. Coming straight from the IdP, the login page would be
refused by OPNsense's HTTP_REFERER check (*The HTTP_REFERER "`https://login.live.com/`"
does not match the predefined settings*), which this keeps on without listing the IdP
under alternate hostnames.

**Upgrading from 2026.10.2 or earlier:** the OIDC post-logout redirect used to be
`https://<opnsense>/`. Register `https://<opnsense>/api/sso/oidc/loggedout` at the IdP
(Entra ID: add it to the app's redirect URIs; Keycloak: *Valid post logout redirect
URIs*). Until then the IdP refuses the redirect after logout: the firewall session is
already ended, but the IdP may show an error and keep its own session. The SAML side
needs no change.

**Back-channel logout (OIDC).** Register
`https://<opnsense>/api/sso/oidc/backchannel?provider=<name>` as the client's back-channel
logout URI and the IdP can end the firewall session by itself - when the user logs out
elsewhere, or when you disable the account. Without it (and without a maximum session
lifetime) an open session survives until it idles out. The endpoint takes only a signed
`logout_token`: issuer, audience, `iat` freshness, the backchannel-logout event, absence
of a `nonce` and single-use `jti` are all checked before any session is ended.

**Front-channel logout (OIDC).** For an IdP without back-channel logout - **Entra ID**,
whose only option is a *Front-channel logout URL* - register
`https://<opnsense>/api/sso/oidc/frontchannel?provider=<name>` instead. The IdP loads it in
an iframe when the user signs out there, and the firewall ends the sessions of that IdP
session. Nothing signs that request, so it relies on the IdP session id: the IdP must send
`sid` (Keycloak: *Front-channel logout session required*), and an `iss` it sends must be
the discovered issuer exactly. The page can be framed by the IdP's origin only.

## API access

The OPNsense **API** only takes its own key and secret - core authenticates the request
before any plugin sees it, so it never accepts a bearer token. Two ways to give it to
something that signs in elsewhere:

- **A key on an SSO account.** An account provisioned by SSO is a normal local account:
  issue it an API key under *System ▸ Access ▸ Users*, and the ACL applies the groups
  os-sso mapped. Its local *password* stays unusable - API keys are separate credentials.
- **Token exchange (workload identity).** Rather than a long-lived key pasted into a
  pipeline, a job trades the token its platform gives it for a key of its own that lives
  a few minutes. Set it up on a **JWT forward-auth** server (issuer, audience, JWKS or key
  of the platform; the trusted proxies can stay empty if it serves only this), tick
  **API token exchange**, and write the **API rules**:

  ```
  repository=acme/infra & ref=refs/heads/main => ci-deploy; sub=system:serviceaccount:ops:backup => backup-api
  ```

  Rules are separated by `;`, conditions by `&` (all must hold), the first match wins, and
  values are shell patterns (`*`, `?`) matched case-sensitively against the claim at that
  (dotted) path. The job then calls:

  ```sh
  curl -s -d provider=github --data-urlencode "subject_token=$TOKEN" \
      https://fw.example.org/api/sso/token/exchange
  # {"api_key":"…","api_secret":"…","username":"ci-deploy","expires_in":900,"token_type":"opnsense-api-key"}
  curl -s -u "$KEY:$SECRET" https://fw.example.org/api/core/firmware/status
  ```

  **Required groups** apply here as they do to a login: on a server that sets them, a token
  whose groups claim holds none is refused before the rules are read. Workload tokens
  usually carry no groups, so give them a server of their own.

  The key belongs to the account the rule names - its privileges are what the key can
  do, so give each workload an account of its own, with only the privileges it needs.
  The account must exist and be enabled; root is never handed out. The key is deleted by
  the session sweeper when **API key lifetime** is up (15 minutes by default, a day at
  most; up to 10 minutes late). When it ends is kept in `config.xml` with the account, so
  renaming the account, restoring a backup or an HA failover does not leave the key
  valid. Every key issued and deleted is in the audit log
  (`api_key_issued`, `api_key_expired`); a refused exchange answers the same
  `invalid_grant` whatever the reason, and logs the reason as a `login_failure` with
  `protocol=api-exchange`.

  **Through an access proxy (people).** Behind a forward-auth proxy - a Teleport app,
  oauth2-proxy - the person never holds the token: the proxy signs every request it
  forwards. Turn on the exchange on that forward-auth server, and a request that comes
  from one of its trusted proxies with no `subject_token` trades the token in the
  proxy's header instead, read exactly as the WebGUI login reads it. With Teleport:

  ```
  roles=opnsense-admins & username=alice => alice
  ```

  ```sh
  tsh login --proxy=teleport.example.org --user=alice
  tsh proxy app opnsense --port 18443
  curl -s -X POST -d provider=teleport http://127.0.0.1:18443/api/sso/token/exchange
  curl -s -u "$KEY:$SECRET" -X POST http://127.0.0.1:18443/api/core/firmware/check
  ```

  Rules match a list claim (Teleport's `roles`, `groups`) when one of its values matches.
  A request the browser marks as cross-site (`Sec-Fetch-Site`) is refused, so another
  site cannot make a signed-in browser mint a key.

  For GitHub Actions: issuer `https://token.actions.githubusercontent.com`, JWKS
  `https://token.actions.githubusercontent.com/.well-known/jwks`, an audience of your
  choice (`core.getIDToken('<audience>')`, or the `audience` input of the job), and rules
  on `repository`, `ref`, `environment` or `job_workflow_ref`. Turn **Single use** on if
  each job mints a fresh token.
