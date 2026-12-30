# Threat model

What os-sso protects, what it trusts, and which risks remain for you to accept. How each
defence works is in the [security model](security.md).

## Recommended settings

| Setting                                                        | Value                                                                                                        |
|----------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------|
| **Required groups**                                            | Always set. If your IdP sends no groups (Google): user creation off, accounts created by hand, and no portal |
| **Applies to**                                                 | Only the services this server is for                                                                         |
| **Strict account binding**, **Strict group sync**              | On, unless two servers front one directory                                                                   |
| **Username claim**                                             | A value the user cannot change                                                                               |
| **Elevated groups** + **Step-up authentication context**       | Your privileged groups, and the value that means MFA                                                         |
| **Maximum session lifetime**                                   | One working day at most for administrators                                                                   |
| **Back-channel logout**, SCIM or **Revalidate sessions every** | At least one per server                                                                                      |
| **Maximum token age** or **Single-use tokens**                 | One of them on every server with **API token exchange**                                                      |
| **Require the username to match**, **Strict User/CN Matching** | On, for a VPN with one certificate per user                                                                  |
| Access to the WebGUI                                           | As narrow as possible. VPN web-auth, back-channel logout and SCIM use the same web server and must reach it  |

## Risks that remain

| Risk                                                                                                                                               | What to do                                                                 |
|----------------------------------------------------------------------------------------------------------------------------------------------------|----------------------------------------------------------------------------|
| **Whoever controls the IdP controls what you map to it**, `admins` included. Step-up does not change that: the IdP also says whether MFA was done. | Protect the IdP like the firewall.                                         |
| **An elevated administrator can create a lasting account or key.**                                                                                 | Watch the audit log and the configuration history.                         |
| **Revocation can take 10 minutes** when the firewall has to ask.                                                                                   | Use SCIM or a logout pushed by the IdP.                                    |
| **With no push, no revalidation and no lifetime**, a session outlives its account.                                                                 | Set one of them.                                                           |
| **Without Required groups**, everyone at the IdP gets in. On the portal, no local account is needed.                                               | Set it.                                                                    |
| **A VPN device code can be forwarded** to someone who approves it.                                                                                 | [Limit the device flow](openvpn.md#clients-without-a-browser-device-flow). |
| **A forwarded JWT can be replayed** until it expires.                                                                                              | [Limit replay](jwt.md#limit-replay).                                       |
| **Backups hold the secrets in clear.**                                                                                                             | Encrypt them.                                                              |
| **The local administrator bypasses the IdP.**                                                                                                      | Long password, TOTP, not for daily use.                                    |

## What is trusted

| Trusted                                        | If it is compromised                                                          |
|------------------------------------------------|-------------------------------------------------------------------------------|
| **The IdP**                                    | The attacker signs in as anyone it may sign in, with every group mapped to it |
| **The SCIM client**                            | Users locked out or created. Never a privileged account or group              |
| **The forward-auth proxy**                     | It can replay the tokens that go through it, not create one                   |
| **CI platforms and clusters** (token exchange) | API keys for the accounts your rules name, never `root`                       |
| **Firewall administrators**, **the HA peer**   | Everything                                                                    |
| **OPNsense, FreeBSD, browsers, TLS**           | Out of scope                                                                  |

## Attackers and defences

| Attacker                              | Tries to                                            | Stopped by                                                                                        |
|---------------------------------------|-----------------------------------------------------|---------------------------------------------------------------------------------------------------|
| Anyone who reaches the WebGUI         | Forge or replay a login, a logout or a SCIM call    | Signatures, single-use values, a login tied to its browser, SCIM token and addresses, rate limits |
| A website the victim visits           | Start or finish a login in their browser            | Only top-level navigations are accepted; return addresses stay on the firewall                    |
| Someone on the network path           | Reuse a code or token                               | TLS checks, PKCE; optionally DPoP, JAR, JARM, mutual TLS                                          |
| An ordinary IdP user                  | Take over an account by choosing its name or e-mail | Binding to the permanent ID, verified e-mails only, no binding to privileged or password accounts |
| The same user                         | Enter a privileged group by naming one at the IdP   | Only your mapping fills groups with privileges                                                    |
| A user of another server              | Cross over to an account that is not theirs         | Strict binding; privileged accounts are never joined by name                                      |
| A thief of an administrator's session | Use their rights                                    | Step-up: the rights last minutes and need a new MFA login                                         |
| A VPN user                            | Use someone else's name, certificate or address     | Name, certificate and address checks. The device flow has no address check                        |
| Someone who left                      | Keep an open session                                | Logout, SCIM, revalidation, session lifetime, unused accounts                                     |
| An IdP that hangs or fails            | Block administrators or the firewall                | Local login, short timeouts, no session ended by an outage                                        |
