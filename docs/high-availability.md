# High availability

## Set it up

1. Install the **same version** of os-sso on both firewalls.
2. Use the shared (CARP) DNS name as **Base URL** of every server and as host of every VPN
   profile. Register that name at the IdP.
3. On the primary, in **System ▸ High Availability ▸ Settings**, select:

   | Item                             | Needed for                                                 |
   |----------------------------------|------------------------------------------------------------|
   | **Single Sign-On**               | OpenVPN web-auth profiles                                  |
   | **Authentication Servers**       | The OIDC, SAML and JWT servers                             |
   | **OpenVPN**                      | The instances. Always together with *Single Sign-On*       |
   | **Users and Groups**             | SSO accounts, group membership, SCIM                       |
   | **Certificates and Authorities** | An IdP signed by your own CA, and the OpenVPN certificates |

4. Run **System ▸ High Availability ▸ Status ▸ Synchronize and reconfigure all**. Repeat after
   each change, or schedule the *HA update and reconfigure backup* cron job.

## Account changes reach the backup at once

OPNsense synchronizes on demand. Until the next run, a failover could bring back an account the
IdP just disabled. So when **Users and Groups** is selected, os-sso pushes its own account
changes itself: SCIM, disabled accounts, elevations, exchanged API keys.

- It sends only users, groups and os-sso's records about them. Unapplied firewall rules stay on
  the primary.
- Changes are grouped: one push after 10 quiet seconds, or after a minute at most.
- A failed push is logged as `ha_sync_failed` and tried again within 10 minutes.

Accounts with a **shell** are the exception: the backup updates its system users at the next
full synchronization.

If your IdP supports several SCIM targets, add the address of each node. Revocation then works
even when the link between the nodes is down.

## After a failover

Sessions are not synchronized. Users sign in again on the WebGUI and the portal. VPN clients
reconnect and sign in again, unless the instance uses an [auth
token](openvpn.md#avoid-a-new-login-at-each-renegotiation) with the same secret on both nodes.
