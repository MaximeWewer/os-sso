# Step-up elevation

Users keep ordinary rights and get `admins`, or another sensitive group, for 15 minutes after a
fresh MFA login.

## Set it up

1. On the OIDC or SAML server, set:

   | Field                          | Example                         |
   |--------------------------------|---------------------------------|
   | Elevated groups (step-up)      | `admins`                        |
   | Group mapping                  | `firewall-admins:admins`        |
   | Elevation time (minutes)       | `15`                            |
   | Step-up authentication context | The value your IdP uses for MFA |

2. Give those users the privilege *System: Access: SSO elevation*, through a group they always
   have.
3. They click **Step up** in **System ▸ Access ▸ SSO Elevation**, and sign in again.

![SSO Elevation, with an active elevation](../assets/sso_elevation.png)

> Keep a local administrator. Between two step-ups, these users have no administrator rights.

## When the rights end

- At the end of the time, at most 10 minutes late.
- At once, with **End elevation now**.

Until then, every open session of the account has the group.

## What to know before you rely on it

- Without a **Step-up authentication context**, a step-up is a new login. MFA is then up to the
  IdP.
- A group elevated on one server is elevated on all of them, JWT and SCIM included.
- A group you assigned by hand stays. SSO Diagnostics lists who holds one without a step-up.
