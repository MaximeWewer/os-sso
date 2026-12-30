# SAML 2.0

## Set it up

1. In **System ▸ Access ▸ Servers ▸ ＋**, choose **SAML 2.0** and fill:

   | Field            | Value                        |
   |------------------|------------------------------|
   | IdP metadata URL | From your IdP                |
   | Base URL         | `https://fw.example.com`     |
   | Groups attribute | The attribute your IdP sends |
   | Required groups  | `firewall-admins`            |

2. Give these URLs to the IdP. The name of the server is part of them:

   |                     | URL                                                        |
   |---------------------|------------------------------------------------------------|
   | Metadata / EntityID | `https://<opnsense>/api/sso/saml/metadata?provider=<name>` |
   | ACS                 | `https://<opnsense>/api/sso/saml/acs?provider=<name>`      |
   | Single Logout       | `https://<opnsense>/api/sso/saml/slo?provider=<name>`      |

3. Click **Test** in **SSO Diagnostics**.

With the metadata URL, a new IdP signing certificate is picked up within 24 hours. Without one,
fill **IdP EntityID**, **IdP SSO URL** and the **IdP x509 certificate** (the full PEM, not a
fingerprint). Fields you fill by hand win over the metadata.

## Providers

| Provider               | IdP EntityID                                            | SSO URL                                                             |
|------------------------|---------------------------------------------------------|---------------------------------------------------------------------|
| **Keycloak**           | `https://<kc>/realms/<realm>`                           | `https://<kc>/realms/<realm>/protocol/saml`                         |
| **Authentik**          | `https://<authentik>/application/saml/<slug>/metadata/` | `https://<authentik>/application/saml/<slug>/sso/binding/redirect/` |
| **Google Workspace**   | `https://accounts.google.com/o/saml2?idpid=<id>`        | `https://accounts.google.com/o/saml2/idp?idpid=<id>`                |
| **Entra ID**, **Okta** | From the metadata URL                                   | From the metadata URL                                               |

Google has no metadata URL: paste its certificate. The form's **Preset** fills these values and
the attribute names.

## What the assertion needs

- A **signature** in RSA-SHA256. Tick **Accept SHA-1 signatures** only for an IdP you cannot
  change yet.
- **At least one attribute.** An empty attribute statement is refused.

If your IdP names attributes by OID (`urn:oid:0.9.2342.19200300.100.1.1`), fill the username,
e-mail and display-name attributes yourself.

## Options

All off by default. Those marked * need the **SP certificate** and **SP private key**.

| Option                                                           | Turn it on when                                                                                   |
|------------------------------------------------------------------|---------------------------------------------------------------------------------------------------|
| **Require signed response**                                      | Your IdP can sign the response as well as the assertion. Recommended.                             |
| **Required authentication context**                              | You require MFA. The answer is checked, not only requested.                                       |
| **Force re-authentication** + **Maximum authentication age**     | Users must sign in again each time. Set both: the age is what proves it happened.                 |
| **Sign the AuthnRequest** *                                      | Strict ADFS, or Keycloak with *Client signature required*.                                        |
| **Sign the SP metadata** *                                       | Your federation only loads signed metadata (Shibboleth, eduGAIN).                                 |
| **Require encrypted assertions**, **Require encrypted NameID** * | Your policy asks for it.                                                                          |
| **IdP metadata signing certificate**                             | The metadata comes from a federation, not from your own IdP.                                      |
| **Send AuthnRequest by HTTP-POST**                               | Your IdP refuses a redirect.                                                                      |
| **Allow IdP-initiated login**                                    | Users start from the IdP portal. Weaker: such a login is not tied to a browser that asked for it. |
