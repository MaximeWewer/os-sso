# High availability

os-sso registers **Single Sign-On** as an OPNsense XMLRPC synchronization area. It
contains the plugin-owned `OPNsense.SSO` model: OpenVPN web-auth profiles, their provider
selection, assigned OpenVPN instance UUIDs, public host and timeout.

Install the same os-sso version on both firewalls before synchronizing. Configure XMLRPC
only on the primary node under **System - High Availability - Settings** and select:

- **Single Sign-On** for the os-sso OpenVPN web-auth profiles;
- **Authentication Servers** for the OIDC and SAML providers and their credentials;
- **OpenVPN** for the server instances and managed authentication directives;
- **Users and Groups** when automatic account creation, group mapping or SCIM is used;
- **Certificates and Authorities** when a provider references certificates from the
  OPNsense trust store.

The profile assignments use OpenVPN instance UUIDs, so **Single Sign-On** and **OpenVPN**
must be synchronized together. After changing either, use **System - High Availability -
Status - Synchronize and reconfigure all**. OPNsense configuration synchronization is
on demand; schedule its **HA update and reconfigure backup** cron action if delayed
replication is acceptable.

Use a shared DNS name on the CARP virtual address as every provider's Base URL and every
VPN profile's firewall host. Register callback, logout and metadata URLs with that shared
name, never a node-specific address.

## What is deliberately not synchronized

XMLRPC copies durable configuration, not live authentication state. Browser sessions,
OIDC state/nonce/PKCE records, SAML request and replay records, rate limits, captive-portal
grants and active OpenVPN tunnels remain local. A failover during a browser ceremony
therefore requires the user to start the login again. Existing OpenVPN clients reconnect
to the newly active node and authenticate again.

## Account changes reach the backup at once

SCIM changes, deprovisioned and unused accounts, elevations and exchanged API keys are
all writes to `config.xml` on the node that makes them. Core's synchronization is on
demand, so until the next one a failover would bring back an account the directory had
just disabled. When **Users and Groups** is selected for synchronization, os-sso pushes
each change of its own to the backup right away, without waiting for that next sync:

- only `system.user`, `system.group` and os-sso's own records about them
  (`OPNsense.SSO.accounts`, `OPNsense.SSO.scimgroups`: IdP bindings, when an elevation
  ends, which groups SCIM created) are sent, through the same XMLRPC call and with
  the same credentials and peer as core's own sync. Nothing else leaves the master, and
  no service is reloaded on the backup, so a firewall rule that was saved but not applied
  yet stays on the master;
- the push waits until changes have stopped for 10 seconds, but never longer than a
  minute, so a directory provisioning a thousand accounts makes one push, not a thousand.
  Logins and SCIM requests never wait on the peer;
- nothing is sent from a CARP backup, nor when **Users and Groups** is not selected:
  whether accounts replicate stays the operator's choice;
- a push that fails (peer down, credentials refused) is logged as `ha_sync_failed` in
  the [audit log](diagnostics.md#audit-log). The change stays pending, and the scheduled
  sweeper tries it again within ten minutes.

Shell accounts are an exception: the backup does not update its system users (the
`login` service) until a full sync. That matters only for an SSO account that was
given shell access. To revoke on both nodes even while the link between them is down,
point the IdP at both node-specific SCIM endpoints as well, if it supports more than
one target. The shared CARP endpoint reaches only the node that is active at that moment.

The generated `vpn.conf` is not copied. OPNsense reloads templates and services on the
backup after synchronization, so each node derives it from synchronized configuration.
If a profile or dependent section is missing, os-sso refuses VPN authentication instead
of falling back to certificate-only access.
