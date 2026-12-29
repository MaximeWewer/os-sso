# Threat model

Who os-sso defends the firewall against, what it takes on trust, and what is left over.
How each defence works is in the [security model](security.md).

## What is protected

- **Administration of the firewall**: the WebGUI, the API, and through them `config.xml`.
- **Network access**: the captive portal and the OpenVPN tunnels.
- **The local accounts**: who they belong to, their groups, their API keys.
- **The secrets os-sso holds**: client secrets and keys, SP keys and SCIM tokens (in
  `config.xml`), refresh tokens (in `/var/db/os-sso`).
- **A way in when SSO is down**: the local administrator.

## What is trusted

| Trusted | For what | If it is compromised |
|---|---|---|
| **The IdP** | Who a person is, which groups they are in, whether they did MFA | Whoever holds it signs in as anyone it may sign in, with every group mapped to it - `admins`, if mapped |
| **The SCIM client** (its token, from an allowed address) | Creating, renaming and disabling this provider's accounts, filling groups without privileges | Users locked out or created; never a privileged account or group |
| **The forward-auth proxy** (JWT) | Putting the token in the header, and removing one a client sent | Replays the tokens that go through it; it cannot sign one |
| **CI platforms and clusters** (API token exchange) | The claims the rules match | An API key for the accounts its rules name, never `root` |
| **The administrators** | Everything | Nothing here limits a `root` or `page-all` holder |
| **The HA peer** | The configuration, secrets included | As this firewall |
| **OPNsense, its plugins, FreeBSD, the browser, TLS and its CAs** | Doing their job | Out of scope |

Each provider is trusted for its own accounts only: that boundary is what [account
binding](security.md#account-binding) and strict binding hold.

## Who attacks, and what stops them

| Attacker | Tries to | Stopped by |
|---|---|---|
| Anyone who reaches the WebGUI | Forge or replay a login response, a logout, a SCIM call | Signatures, `state`/`nonce`/PKCE, single-use requests and assertions, browser binding, bearer token and source addresses, rate limits |
| A site the victim visits | Start or complete a login, or a logout, in their browser | Top-level navigations only, a login bound to the browser that started it, same-site return addresses |
| Someone on the path | Reuse a code or a token | TLS checked on every IdP call, PKCE, optionally DPoP, JAR/JARM and mutual TLS |
| An ordinary user of the IdP | Take over another account, or a local administrator's, by choosing its name or email | Binding to the subject, verified emails only, no binding to a privileged or password account |
| The same user | Get into a privileged group by naming one at the IdP | Only an explicit mapping fills a group that carries privileges |
| A user of another provider | The same across providers | Strict binding; a privileged account is never joined by name; a group elevated on one provider is on all |
| Someone holding a stolen administrator session | Use the administrator's rights | Elevated groups: held for minutes, after a new MFA |
| A VPN user | Use another's certificate, address, name or provider | The verdict binds the address (not in the device flow), provider and username; **Strict User/CN Matching** binds the certificate |
| Someone who left | Keep what they had open | Logout, SCIM, revalidation, session lifetime, unused accounts |
| An IdP that is down or hangs | Lock administrators out, stall the firewall | Local login, short timeouts, an outage ends no session |

## What is left over

These are accepted, not overlooked. Decide whether they are acceptable for you too.

- **The IdP decides.** Map `admins` to an IdP group and whoever administers that IdP
  administers the firewall. Elevated groups do not change that: the IdP is also the one
  that says MFA was done.
- **An elevation can be made permanent.** During those minutes an administrator can create
  a local account or an API key that outlives them. Watch the audit log and the
  configuration history for it.
- **Revocation is not instant** when the firewall has to ask: the sweeper runs every 10
  minutes. A logout pushed by the IdP and SCIM act at once.
- **With no push, no revalidation and no session lifetime**, a session outlives the
  account behind it for as long as it is used.
- **Without *Required groups***, every account the IdP signs in passes the provider. On
  the portal that is network access, with no local account needed: anyone with an address,
  on an IdP open to the public.
- **A device code can be passed on** to someone who approves it in good faith - see
  [device flow](services.md#clients-without-a-browser-device-flow).
- **A forwarded JWT is a bearer token**: replayable until it expires, unless its age is
  bounded or it is single-use - see [replay window](jwt.md#bounding-the-replay-window).
- **Backups carry the secrets.** `config.xml`, its history and its exports hold them in
  the clear, as for every OPNsense credential: encrypt the exports.
- **Break-glass is a password.** It bypasses the IdP by design: a long one, TOTP, and not
  used day to day.

## Settings that follow from it

| | |
|---|---|
| **Required groups** | Always, on every provider; with an IdP that sends no groups (Google), user creation off and accounts created by hand, and not for the portal |
| **Applies to** | Only the doors the provider is for |
| **Strict account binding**, **Strict group sync** | On, unless two servers front one directory |
| **Username claim** | One the user cannot change |
| **Elevated groups** and **Step-up authentication context** | The privileged groups, and the context that means MFA at your IdP: without it a step-up is only a new login |
| **Maximum session lifetime** | A working day at most for administrators |
| **Revalidate sessions every**, or back-channel logout | One of them, on every provider |
| **Maximum token age** or **Single-use tokens** | One of them, with the API token exchange |
| **Require the username to match**, **Strict User/CN Matching** | On, for a VPN with a certificate per user |
| Access to the WebGUI | As narrow as its users allow. VPN web-auth and the IdP's pushes (logout, SCIM) use the same web server, so it has to be reachable from where they come |
