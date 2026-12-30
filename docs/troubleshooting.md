# Troubleshooting

## Find the reason

The login page never says why a login was refused. The **audit log** does: **System ▸ Log Files
▸ Audit**, search for `login_failure`.

```text
os-sso: event=login_failure protocol=oidc provider=keycloak user=bob ip=198.51.100.4 reason="SSO: 'bob' is in none of the groups required by this provider"
```

More detail is in **System ▸ Log Files ▸ General**, program `os-sso`. To check the URLs and
whether the IdP answers, open [SSO Diagnostics](monitoring.md#sso-diagnostics).

## A login is refused

| `reason` contains                                       | Do this                                                                                                                  |
|---------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------|
| `is in none of the groups required`                     | The user is not in a **Required groups** group, or the IdP sends no groups. Check the [groups claim](oidc.md#providers). |
| `auto-creation is disabled`                             | Create the account, or turn on **Automatic user creation**.                                                              |
| `collides with an existing local account`               | An account with a password has that name. [Link it](accounts.md#link-an-account-by-hand), or rename it.                  |
| `refusing to bind to privileged local account`          | os-sso never takes over an administrator by name. [Link it](accounts.md#link-an-account-by-hand).                        |
| `is claimed by provider`                                | Another server owns the account. Link it, or turn **Strict account binding** off if both serve the same directory.       |
| `is already bound to another` subject                   | The username changed hands at the IdP. If that is right, link the new subject.                                           |
| `does not assert it as verified`                        | The username claim is `email`: have the IdP send `email_verified: true`, or use `preferred_username`.                    |
| `is missing, disabled or expired`                       | Enable the local account, or check its expiry date.                                                                      |
| `is not enabled for webgui logins` (or `vpn`, `portal`) | Add the service to **Applies to**.                                                                                       |
| `discovery issuer does not match`                       | Copy the issuer from the discovery document, trailing slash included.                                                    |
| `state mismatch`                                        | The login was started on another host name, or took too long. Open the WebGUI on its **Base URL**.                       |
| `signature algorithm is not allowed`                    | The IdP signs with `PS256` or a shared secret. Switch it to `RS256`.                                                     |
| `outside the portal access hours`                       | See [Portal time by group](captive-portal.md#limit-time-and-access-hours).                                               |
| `no API rule of`                                        | No [API rule](api.md#set-it-up) matches the token's claims.                                                              |

### Other causes

| Symptom                                      | Do this                                                                                         |
|----------------------------------------------|-------------------------------------------------------------------------------------------------|
| `SSL certificate problem` in the general log | Import the IdP's CA. [How](configuration.md#if-your-idp-uses-an-internal-certificate-authority) |
| Error 429, `rate_limited` in the audit log   | Too many unfinished or refused logins from one address. [Limits](limits.md#request-limits)      |

## A VPN connection is refused

| Symptom                                                                | Cause                                                                                                                         |
|------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------|
| Refused at once, `client has no webauth capability` in the OpenVPN log | The client cannot open a browser. Use another client, or the [device flow](openvpn.md#clients-without-a-browser-device-flow). |
| `client/browser ip mismatch`                                           | The browser reached the firewall from another address than the VPN client (IPv6 and IPv4, or another NAT).                    |
| `username mismatch`, `certificate mismatch`                            | See [Who may use which tunnel](openvpn.md#who-may-use-which-tunnel).                                                          |

## Logout ends on an IdP error page

Register the [post-logout redirect](oidc.md#at-the-idp) at the IdP.

## Another call fails

| Call      | See                                                          |
|-----------|--------------------------------------------------------------|
| API key   | [Status codes](api.md#read-the-answer)                       |
| SCIM      | [Error codes](scim.md#error-codes)                           |
| JWT login | [The login button fails](jwt.md#when-the-login-button-fails) |
