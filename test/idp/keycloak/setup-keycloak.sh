#!/usr/bin/env bash
# Configure Keycloak (realm + OIDC client + SAML client + test user) for os-sso.
set -euo pipefail
cd "$(dirname "$0")"
PW=$(grep KC_ADMIN_PASSWORD .env | cut -d= -f2)
KC=(docker exec keycloak /opt/keycloak/bin/kcadm.sh)
R=opnsense
# The SP base URL the browser (and therefore the IdP) uses. Overridable because the
# lab's forwarded WebGUI port is overridable -- see test/Vagrantfile SSO_GUI_PORT.
SP_BASE="${SP_BASE:-https://192.168.60.10}"
# os-sso gives every SAML server its own SP identity, so the EntityID/ACS/SLO all
# carry ?provider=<auth server name>. Must match the name registered in OPNsense.
SAML_PROVIDER="${SAML_PROVIDER:-keycloak-saml}"

"${KC[@]}" config credentials --server http://localhost:8080 --realm master --user admin --password "$PW" >/dev/null

# Realm (idempotent)
"${KC[@]}" get "realms/$R" >/dev/null 2>&1 || "${KC[@]}" create realms -s realm="$R" -s enabled=true >/dev/null
echo "realm: $R"

# --- OIDC client ---
CID=$("${KC[@]}" get clients -r "$R" -q clientId=opnsense-oidc --fields id --format csv --noquotes 2>/dev/null | tr -d '\r')
if [ -z "$CID" ]; then
  CID=$("${KC[@]}" create clients -r "$R" \
    -s clientId=opnsense-oidc -s protocol=openid-connect \
    -s publicClient=false -s standardFlowEnabled=true \
    -s "redirectUris=[\"$SP_BASE/api/sso/oidc/callback\"]" \
    -s 'webOrigins=["+"]' -i 2>/dev/null | tr -d '\r')
fi
# Re-apply the redirect URIs every run: SP_BASE may have changed since the client was
# created, and a stale redirect_uri is refused by Keycloak at login time. The
# post-logout one is where RP-initiated logout comes back to (the no-referrer page,
# not '/': see OidcController::loggedoutAction).
"${KC[@]}" update "clients/$CID" -r "$R" \
  -s "redirectUris=[\"$SP_BASE/api/sso/oidc/callback\"]" -s 'webOrigins=["+"]' \
  -s "attributes.\"post.logout.redirect.uris\"=$SP_BASE/api/sso/oidc/loggedout" \
  -s frontchannelLogout=true \
  -s "attributes.\"frontchannel.logout.url\"=$SP_BASE/api/sso/oidc/frontchannel?provider=keycloak" \
  -s 'attributes."frontchannel.logout.session.required"=true' \
  -s 'attributes."oauth2.device.authorization.grant.enabled"=true' 2>/dev/null || true
SECRET=$("${KC[@]}" get "clients/$CID/client-secret" -r "$R" 2>/dev/null | grep -o '"value"[^,]*' | cut -d'"' -f4)
echo "oidc_client_uuid=$CID"
echo "oidc_client_secret=$SECRET"
# A mapper that answers the OIDC "claims" request parameter: an essential fw_role claim
# requested with a value comes back with that value (oidc.sh, requested claims case).
if ! "${KC[@]}" get "clients/$CID/protocol-mappers/models" -r "$R" 2>/dev/null | grep -q '"name" : "fw_role"'; then
  "${KC[@]}" create "clients/$CID/protocol-mappers/models" -r "$R" \
    -s name=fw_role -s protocol=openid-connect -s protocolMapper=oidc-claims-param-value-idtoken-mapper \
    -s 'config."claim.name"=fw_role' -s 'config."id.token.claim"=true' >/dev/null 2>&1 || true
fi

# --- SAML client (SP) ---
# Keycloak signs the assertion with the realm key; SP request signature not required.
SAML_ENTITY="$SP_BASE/api/sso/saml/metadata?provider=$SAML_PROVIDER"
SCID=$("${KC[@]}" get clients -r "$R" -q clientId="$SAML_ENTITY" --fields id --format csv --noquotes 2>/dev/null | tr -d '\r')
if [ -z "$SCID" ]; then
  # Fine-grained ACS + SLO URLs instead of adminUrl (the Master SAML Processing URL
  # would otherwise be used for BOTH ACS and the LogoutResponse, sending SLO replies
  # to /acs). Keep the SLO endpoint distinct so the round-trip lands on /slo.
  SCID=$("${KC[@]}" create clients -r "$R" \
    -s clientId="$SAML_ENTITY" -s protocol=saml \
    -s "redirectUris=[\"$SP_BASE/api/sso/saml/acs?provider=$SAML_PROVIDER\"]" \
    -s frontchannelLogout=true \
    -s 'attributes."saml.assertion.signature"=true' \
    -s 'attributes."saml.server.signature"=true' \
    -s 'attributes."saml.client.signature"=false' \
    -s 'attributes."saml_name_id_format"=username' \
    -s 'attributes."saml_force_name_id_format"=true' \
    -s "attributes.\"saml_assertion_consumer_url_post\"=$SP_BASE/api/sso/saml/acs?provider=$SAML_PROVIDER" \
    -s "attributes.\"saml_assertion_consumer_url_redirect\"=$SP_BASE/api/sso/saml/acs?provider=$SAML_PROVIDER" \
    -s "attributes.\"saml_single_logout_service_url_redirect\"=$SP_BASE/api/sso/saml/slo?provider=$SAML_PROVIDER" \
    -s "attributes.\"saml_single_logout_service_url_post\"=$SP_BASE/api/sso/saml/slo?provider=$SAML_PROVIDER" \
    -s 'attributes."saml_idp_initiated_sso_url_name"=opnsense-sso' \
    -i 2>/dev/null | tr -d '\r')
fi
# Same for the SAML client: EntityID (clientId) cannot change without recreating it,
# but the ACS/SLO endpoints can and must follow SP_BASE.
"${KC[@]}" update "clients/$SCID" -r "$R" \
  -s "redirectUris=[\"$SP_BASE/api/sso/saml/acs?provider=$SAML_PROVIDER\"]" \
  -s "attributes.\"saml_assertion_consumer_url_post\"=$SP_BASE/api/sso/saml/acs?provider=$SAML_PROVIDER" \
  -s "attributes.\"saml_assertion_consumer_url_redirect\"=$SP_BASE/api/sso/saml/acs?provider=$SAML_PROVIDER" \
  -s "attributes.\"saml_single_logout_service_url_redirect\"=$SP_BASE/api/sso/saml/slo?provider=$SAML_PROVIDER" \
  -s "attributes.\"saml_single_logout_service_url_post\"=$SP_BASE/api/sso/saml/slo?provider=$SAML_PROVIDER" \
  -s 'attributes."saml_idp_initiated_sso_url_name"=opnsense-sso' 2>/dev/null || true
echo "saml_client_uuid=$SCID"

# --- test user ---
UID_=$("${KC[@]}" get users -r "$R" -q username=kctest --fields id --format csv --noquotes 2>/dev/null | tr -d '\r')
if [ -z "$UID_" ]; then
  UID_=$("${KC[@]}" create users -r "$R" -s username=kctest -s enabled=true \
    -s email=kctest@example.com -s firstName=KC -s lastName=Test -s emailVerified=true \
    -i 2>/dev/null | tr -d '\r')
fi
"${KC[@]}" set-password -r "$R" --userid "$UID_" --new-password 'Test12345!' 2>/dev/null || true
echo "user_uuid=$UID_"

# --- IdP SAML signing certificate (for the OPNsense SP to trust) ---
# Pick the SIGNING key, by algorithm and use -- not the first certificate in the list.
# A realm carries several keys (RS256/SIG, RSA-OAEP/ENC, AES, HS512) in no guaranteed
# order, and here the encryption certificate comes first: taking it registered a key
# Keycloak never signs with, and every assertion was then rejected for a bad signature.
"${KC[@]}" get "keys" -r "$R" 2>/dev/null | python3 -c '
import json, sys
keys = json.load(sys.stdin).get("keys", [])
for k in keys:
    if k.get("algorithm") == "RS256" and k.get("use") == "SIG" and k.get("certificate"):
        sys.stdout.write(k["certificate"])
        break
' > /tmp/kc-saml-cert.txt || true
echo "saml_cert_written=$(wc -c </tmp/kc-saml-cert.txt 2>/dev/null || echo 0)"

# Persist everything the next step needs, under the same key names Authentik's setup
# writes, so one registration script can consume either IdP without special-casing.
# SAML_ENTITY is kept for compatibility with anything already reading this file.
IDP_BASE="${IDP_BASE:-https://keycloak.test:9443}"
cat > /tmp/kc-out.env <<EOF
OIDC_CLIENT_ID=opnsense-oidc
OIDC_CLIENT_SECRET=$SECRET
OIDC_ISSUER=$IDP_BASE/realms/$R
SAML_IDP_ENTITY=$IDP_BASE/realms/$R
SAML_IDP_SSO=$IDP_BASE/realms/$R/protocol/saml
SAML_CERT=$(cat /tmp/kc-saml-cert.txt 2>/dev/null || true)
SAML_ENTITY=$SAML_ENTITY
EOF
echo "DONE -> /tmp/kc-out.env"
