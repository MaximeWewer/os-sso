# OpenVPN

The client connects, the user signs in with a browser, and the tunnel comes up. The client
certificate still proves the device; the IdP login proves the person.

## Set it up

1. In **VPN ▸ OpenVPN ▸ Instances**, on an enabled **server**: keep client certificates
   required and leave **Authentication** empty.
2. In **System ▸ Access ▸ SSO VPN web-auth**, add a profile:

   | Field                           | Value                                                     |
   |---------------------------------|-----------------------------------------------------------|
   | Protocol, Authentication server | Your OIDC or SAML server                                  |
   | OpenVPN server instances        | The server from step 1                                    |
   | Firewall host[:port]            | The name the user's browser opens, e.g. `vpn.example.com` |

3. Click **Apply**. It configures the instance for you.

![OpenVPN web-auth profile](../assets/vpn_settings.png)

## What the user sees

The user first confirms that they started the connection, then signs in:

![Confirmation page: Did you just start this VPN connection?](../assets/vpn_confirm.png)

The client log should show:

```text
Info command was pushed by server ('WEB_AUTH::https://vpn.example.com/api/sso/oidc/login?...')
Initialization Sequence Completed
```

> The browser must reach the firewall from the **same address as the VPN client**: same NAT,
> and IPv4 for both or IPv6 for both.

To manage profiles from Ansible, see [Automation](automation.md#openvpn-profiles).

## What happens when you edit the instance

Saving the instance in **VPN ▸ OpenVPN ▸ Instances** removes the SSO settings from it. os-sso
puts them back right after. If the instance was restarted in between, it is restarted once
more, so that it never accepts a client certificate alone.

## Who may use which tunnel

| Setting                           | Where                  | Effect                                                                                                                |
|-----------------------------------|------------------------|-----------------------------------------------------------------------------------------------------------------------|
| **Require the username to match** | Profile, on by default | The name sent by the client must be the account that signs in. OpenVPN uses that name for client overrides and rules. |
| **Strict User/CN Matching**       | OpenVPN instance       | The certificate must belong to that account too. Without it, anyone who can sign in may use anyone's certificate.     |

## Avoid a new login at each renegotiation

Set **Auth Token Lifetime** on the OpenVPN instance. A logout or a revocation still ends the
tunnel. On an HA pair, use the same **Auth Token secret** on both nodes.

## Clients without a browser (device flow)

For a server, a router or an SSH session. OIDC only.

1. At the IdP, allow the device grant on the client. Keycloak: **Capability config ▸ OAuth 2.0
   Device Authorization Grant**.
2. On the profile, tick **Device flow for clients without a browser**.
3. Add this line to the client configuration:

   ```text
   setenv IV_SSO crtext
   ```

The client logs a link and a code (`--verb 4`, or its management interface). Approve it from a
phone or laptop:

```text
Sign in at https://idp.example.org/device?user_code=WDJB-MJHT on any device and confirm the code WDJB-MJHT.
```

> **A code can be forwarded.** Whoever approves it opens the sender's tunnel. Require a client
> certificate, keep **Required groups** narrow, and tell users to approve only a code their own
> client is showing.

The IdP has 3 seconds to answer. If it does not, device logins at that IdP are refused for a
minute; other VPN traffic is not affected.

## Taking an instance off SSO

Disabling or deleting a profile does **not** open its server: new logins are refused, because
only the client certificate would be left. Then choose one:

- select the instance in another enabled profile;
- set **Authentication** on the instance and save it;
- save the instance with **Authentication** empty, to accept the certificate alone.

## Manual directives

A profile with no instance selected works with a directive you write in the server
configuration yourself. `staff` is the profile name:

```text
auth-user-pass-verify "/usr/local/opnsense/scripts/OPNsense/SSO/auth-user-pass-verify.sh staff" via-file
```

Add `strict-cn=1` after the profile name to check the certificate name, or `strict-cn=2` to
ignore case. To hand the instance over to the plugin, select it in the profile and apply.
