# Install

## Requirements

- OPNsense **25.7 or newer**.
- An identity provider: Keycloak, Authentik, Entra ID, Okta, Google...
- For OpenVPN login: OpenVPN 2.6+ on the firewall and a client that supports web-auth
  (OpenVPN Connect, OpenVPN 3 Linux, OpenVPN 2.6+ on Windows).

## From a release

> **OPNsense 26.7: update the firewall first** (**System ▸ Firmware**). The `pkg` it was
> released with (2.3.1) crashes on this package. If `pkg add` ended with
> `Segmentation fault`, update OPNsense and run the same command again.

1. Find your ABI and download the matching package from [Releases](../../../releases):

   ```sh
   pkg config ABI     # FreeBSD:14:amd64 -> ...-FreeBSD-14.pkg
   ```

2. Check that this repository built it. Run this on any machine with the
   [GitHub CLI](https://cli.github.com):

   ```sh
   gh attestation verify os-sso-devel-*-FreeBSD-14.pkg --repo MaximeWewer/os-sso
   ```

   `SHA256SUMS`, on the release page, only shows that the download is intact.

3. Install it on the firewall, then reload the WebGUI:

   ```sh
   pkg add os-sso-devel-*-FreeBSD-14.pkg
   ```

The new types are in **System ▸ Access ▸ Servers**. Next: [Configuration](configuration.md).

**No Logout item in the menu?** The user needs the *Lobby: Logout* privilege. Groups that had
core's logout privilege, or *All pages*, have it already. Add it to groups you create later.

## Upgrading

Install the new package with `pkg add -f`. Settings are kept. If you come from an old version:

| From               | Do this                                                                                                                                                                                                       |
|--------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| 2026.12.1 or older | Groups granted with **Strict group sync** off were not recorded as SSO grants. Review them once by hand.                                                                                                      |
| 2026.11.2 or older | Read the system log after the upgrade. It names the SSO-created accounts that have a local password: check who they belong to.                                                                                |
| 2026.11.1 or older | Check SSO Diagnostics for accounts that share a uid ([advisory](https://github.com/MaximeWewer/os-sso/security/advisories/GHSA-wvvw-f723-h7ph)). [How to separate them](security.md#two-accounts-on-one-uid). |
| 2026.10.2 or older | Register `https://<opnsense>/api/sso/oidc/loggedout` at the IdP as post-logout redirect, instead of `https://<opnsense>/`.                                                                                    |

## Firmware upgrades and removal

Removing the package leaves its settings in `config.xml` (`OPNsense/SSO`). They come back when
you reinstall it, and they are part of a normal configuration backup.

While the package is missing, SSO logins fail. OpenVPN servers under SSO also refuse new
logins; they never fall back to the client certificate alone.

## From source

Run `make package` on an OPNsense development VM.
