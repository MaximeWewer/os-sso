#!/usr/bin/env bash
# End-to-end test of the December 2026 features against the real firewall and a real
# Keycloak, driven from the HOST:
#
#   A. expiring credentials -- the sweeper reports them to the audit log once a day, the
#      dashboard summary and SSO Diagnostics show them;
#   B. unused accounts -- a real login records the last login, the sweeper disables an
#      account past its provider's limit and ends its session, the next real login
#      enables it again;
#   C. e-mail domains -- the login page shows the box, the address routes to its
#      provider, the IdP receives it as login_hint (Keycloak prefills with it), and the whole ceremony started
#      from the box signs in;
#   D. the servers API -- the ACL refuses a key without the privilege, a server added
#      through the API is one a real person can sign in with, a secret round-trips
#      masked without breaking that login, and a change and a delete land in the audit
#      log;
#   E. IdP reachability -- a provider whose IdP refuses connections is reported down by
#      the sweeper after two failed probes (one audit line), shown on the dashboard and
#      SSO Diagnostics, and reported recovered once it points at the real Keycloak.
#
# Usage: SSO_GUI_PORT=8444 ./features.sh            (or through ./run-all.sh features)
set -uo pipefail
self=$0
[ -L "$self" ] && self=$(readlink -f -- "$self" 2>/dev/null || printf '%s' "$self")
cd "$(CDPATH= cd -- "$(dirname -- "$self")" && pwd)" || exit 1
[ -r lib/idp_login.py ] || { echo "FATAL: lib/idp_login.py not found next to $self" >&2; exit 1; }

GUI="${SSO_GUI_URL:-https://192.168.60.10}"
IDP="${IDP:-keycloak}"
PROVIDER="${SSO_PROVIDER:-keycloak}"
SAML_PROVIDER="${SSO_SAML_PROVIDER:-keycloak-saml}"
IDP_USER="${IDP_USER:-kctest}"
IDP_PASS="${IDP_PASS:-Test12345!}"
IDP_MAIL="${IDP_MAIL:-kctest@example.com}"
H=/home/vagrant/os-sso/test/vagrant
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
pass=0; fail=0

ok()    { echo "  PASS $1"; pass=$((pass+1)); }
ko()    { echo "  FAIL $1"; fail=$((fail+1)); }
check() { [ "$2" = "$3" ] && ok "$1 ($3)" || ko "$1 (expected $2, got $3)"; }
has()   { case "$3" in *"$2"*) ok "$1" ;; *) ko "$1 (no '$2' in: $(printf '%s' "$3" | head -c 300))" ;; esac; }
hasnt() { case "$3" in *"$2"*) ko "$1 (found '$2')" ;; *) ok "$1" ;; esac; }
vm()    { vagrant ssh -c "sudo sh -c '$1'" 2>/dev/null | tr -d '\r'; }
authed(){ [ "$(curl -sk -b "$1" -o /dev/null -w '%{http_code}' "$GUI/api/core/menu/search")" = "200" ]; }
login() {
    python3 lib/idp_login.py --gui "$GUI" --provider "${PROV:-$PROVIDER}" --protocol oidc --idp "$IDP" \
        --user "$IDP_USER" --password "$IDP_PASS" --jar "$1" "${@:2}" | tail -1
}
# The API as root, and as an account without the privilege.
api()   { curl -sk -u "$ROOT_KEY" "$GUI$1"; }
apip()  { curl -sk -u "$ROOT_KEY" -H 'Content-Type: application/json' -X POST "$GUI$1" -d "$2"; }
code()  { curl -sk -o /dev/null -w '%{http_code}' "$@"; }
json()  { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval(sys.argv[1], {}, {"d": d}))' "$1"; }
set_field() { vm "php $H/set_authserver.php $1 $2" >/dev/null; }
audit() { vm "cat /var/log/audit/audit_*.log 2>/dev/null | grep \"os-sso: event=$1\" | tail -1"; }
sweep() { vm "configctl sso expire_sessions"; }
reset_users() { vm "php $H/reset_sso_users.php" >/dev/null; vm "rm -f /var/db/os-sso/ratelimit/*.json" >/dev/null; }

echo "=== os-sso features end-to-end ($GUI, idp=$IDP, provider=$PROVIDER) ==="
ROOT_KEY=$(vm "php $H/api_key.php root" | tail -1)
PROBE_KEY=$(vm "php $H/api_key.php apiprobe" | tail -1)
case "$ROOT_KEY" in *:*) ;; *) echo "FATAL: could not mint an API key ($ROOT_KEY)"; exit 1 ;; esac
TODAY=$(date -u +%Y-%m-%d)
IN10=$(date -u -d '+10 days' +%Y-%m-%d)

# --- D. the servers API --------------------------------------------------------
echo ">>> D1: the ACL"
check "a key without the privilege is refused" 403 "$(code -u "$PROBE_KEY" "$GUI/api/sso/servers/search")"
check "root reads the list" 200 "$(code -u "$ROOT_KEY" "$GUI/api/sso/servers/search")"
has "the lab provider is listed" "\"name\":\"$PROVIDER\"" "$(api /api/sso/servers/search)"
check "a schema per type" boolean "$(api /api/sso/servers/schema/oidc | json 'd["fields"]["sso_use_pkce"]["kind"]')"

echo ">>> D2: reading never shows a secret"
GOT=$(api "/api/sso/servers/get/$PROVIDER")
check "the client secret reads masked" '********' "$(printf '%s' "$GOT" | json 'd["server"]["sso_client_secret"]')"
SECRET=$(vm "php $H/dump_authserver.php $PROVIDER sso_client_secret" | tail -1)
hasnt "and the real one is nowhere in the answer" "$SECRET" "$GOT"
check "an unknown server is a 404" 404 "$(code -u "$ROOT_KEY" "$GUI/api/sso/servers/get/nope")"

echo ">>> D3: adding a server through the API"
OUT=$(apip /api/sso/servers/add '{"server":{"type":"oidc","name":"e2e-api","sso_issuer":"http://insecure"}}')
check "an invalid server is refused" failed "$(printf '%s' "$OUT" | json 'd["status"]')"
has "naming the field" sso_issuer "$OUT"
ISSUER=$(vm "php $H/dump_authserver.php $PROVIDER sso_issuer" | tail -1)
CLIENT=$(vm "php $H/dump_authserver.php $PROVIDER sso_client_id" | tail -1)
BODY=$(python3 -c 'import json,sys; print(json.dumps({"server": {"type": "oidc", "name": "e2e-api",
    "sso_issuer": sys.argv[1], "sso_client_id": sys.argv[2], "sso_client_secret": sys.argv[3],
    "sso_base_url": sys.argv[4], "sso_create_users": True, "sso_default_groups": ["admins"],
    "sso_strict_binding": False, "sso_scopes": "openid,email,profile"}}))' "$ISSUER" "$CLIENT" "$SECRET" "$GUI")
ADDED=$(apip /api/sso/servers/add "$BODY")
check "a valid server is added" ok "$(printf '%s' "$ADDED" | json 'd["status"]')"
[ "$(printf '%s' "$ADDED" | json 'd["status"]')" = ok ] || echo "    the API said: $ADDED (issuer '$ISSUER', client '$CLIENT')"
check "the same name twice is refused" failed "$(apip /api/sso/servers/add "$BODY" | json 'd["status"]')"
has "the add is audited with the API user" "provider=e2e-api type=oidc by=root" "$(audit provider_added)"
has "core's login page offers it" "provider=e2e-api" "$(curl -sk "$GUI/")"

echo ">>> D4: a real person signs in through the server the API made"
reset_users
check "login through e2e-api -> 302" 302 "$(PROV=e2e-api login "$W/jar-api")"
authed "$W/jar-api" && ok "the session is live" || ko "the session is live"

echo ">>> D5: changing it, the secret sent back masked"
OUT=$(apip /api/sso/servers/set/e2e-api '{"server":{"sso_client_secret":"********","sso_button_label":"Via API"}}')
check "a partial change is accepted" ok "$(printf '%s' "$OUT" | json 'd["status"]')"
check "the label changed" "Via API" "$(api /api/sso/servers/get/e2e-api | json 'd["server"]["sso_button_label"]')"
check "the secret did not" "$SECRET" "$(vm "php $H/dump_authserver.php e2e-api sso_client_secret" | tail -1)"
reset_users
check "and the login still works" 302 "$(PROV=e2e-api login "$W/jar-api2")"
has "the change is audited with its fields" "fields=sso_button_label by=root" "$(audit provider_changed)"
check "renaming is refused" failed "$(apip /api/sso/servers/set/e2e-api '{"server":{"name":"other"}}' | json 'd["status"]')"

echo ">>> D6: deleting it"
check "the delete is accepted" ok "$(apip /api/sso/servers/del/e2e-api '{}' | json 'd["status"]')"
check "it is gone" 404 "$(code -u "$ROOT_KEY" "$GUI/api/sso/servers/get/e2e-api")"
has "the delete is audited" "provider=e2e-api by=root" "$(audit provider_deleted)"
check "a read-only GET of a write is refused" 405 "$(code -u "$ROOT_KEY" "$GUI/api/sso/servers/del/$PROVIDER")"
check "the lab provider is still there" 200 "$(code -u "$ROOT_KEY" "$GUI/api/sso/servers/get/$PROVIDER")"

# --- A. expiring credentials ----------------------------------------------------
echo ">>> A1: a client secret that ends in 10 days"
apip "/api/sso/servers/set/$PROVIDER" "{\"server\":{\"sso_client_secret_expires\":\"$IN10\"}}" >/dev/null
vm "rm -f /var/db/os-sso/run/expiry-reported.json" >/dev/null
has "the sweeper reports it" "reported 1 expiring credential(s)" "$(sweep)"
has "to the audit log, as a warning naming provider and date" \
    "event=credential_expiring provider=$PROVIDER credential=client_secret expires=$IN10 days_left=9" "$(audit credential_expiring)"
has "a second sweep the same day stays quiet" "reported 0 expiring credential(s)" "$(sweep)"
SUMMARY=$(api /api/sso/diagnostics/summary)
check "the dashboard summary shows it" client_secret "$(printf '%s' "$SUMMARY" | json '[c["credential"] for c in d["credentials"] if c["provider"]=="'"$PROVIDER"'"][0]')"
check "as expiring" expiring "$(printf '%s' "$SUMMARY" | json '[c["state"] for c in d["credentials"] if c["provider"]=="'"$PROVIDER"'"][0]')"
PROVIDERS=$(api /api/sso/diagnostics/providers)
check "SSO Diagnostics reads the SAML provider's pinned certificate" idp_certificate \
    "$(printf '%s' "$PROVIDERS" | json '[c["credential"] for p in d["providers"] if p["name"]=="'"$SAML_PROVIDER"'" for c in p["credentials"]][0]')"
check "with a real end date" True \
    "$(printf '%s' "$PROVIDERS" | json '[c["expires_at"] for p in d["providers"] if p["name"]=="'"$SAML_PROVIDER"'" for c in p["credentials"]][0] > 1700000000')"
check "an expired secret is an error" ok "$(apip "/api/sso/servers/set/$PROVIDER" "{\"server\":{\"sso_client_secret_expires\":\"$TODAY\"}}" | json 'd["status"]')"
sweep >/dev/null
has "reported as credential_expired" "event=credential_expired provider=$PROVIDER" "$(audit credential_expired)"
check "an impossible date is refused by the API" failed \
    "$(apip "/api/sso/servers/set/$PROVIDER" '{"server":{"sso_client_secret_expires":"2027-02-30"}}' | json 'd["status"]')"
apip "/api/sso/servers/set/$PROVIDER" '{"server":{"sso_client_secret_expires":""}}' >/dev/null
SUMMARY=$(api /api/sso/diagnostics/summary)
check "cleared, it leaves the dashboard at once" 0 "$(printf '%s' "$SUMMARY" | json 'len([c for c in d["credentials"] if c["provider"]=="'"$PROVIDER"'"])')"

# --- B. unused accounts ------------------------------------------------------------
echo ">>> B1: a real login records the last login"
reset_users
set_field "$PROVIDER" sso_inactive_days=30
check "login -> 302" 302 "$(login "$W/jar-b1")"
REC=$(vm "php $H/last_login.php $IDP_USER" | tail -1)
UUID=${REC%% *}
[ -n "$UUID" ] && ok "the account exists ($UUID)" || ko "the account exists"
check "its login is recorded, just now" True "$(python3 -c 'import sys,time; print(abs(int(sys.argv[1]) - time.time()) < 300)' "${REC##* }")"
LINKS=$(api /api/sso/links/list)
check "SSO Account Links shows it" True "$(printf '%s' "$LINKS" | json '[l["last_login"] for l in d["links"] if l["user"]=="'"$IDP_USER"'"][0] > 0')"
check "SSO Diagnostics shows the limit" 30 "$(api /api/sso/diagnostics/providers | json '[p["inactive_days"] for p in d["providers"] if p["name"]=="'"$PROVIDER"'"][0]')"

echo ">>> B2: within its limit nothing happens"
has "the sweep disables nothing" "disabled 0 inactive account(s)" "$(sweep)"
authed "$W/jar-b1" && ok "the session is still live" || ko "the session is still live"

echo ">>> B3: past its limit the account is disabled and its session ended"
REC=$(vm "php $H/last_login.php $IDP_USER 31" | tail -1)
OLD=${REC##* }
has "the sweep disables it" "disabled 1 inactive account(s)" "$(sweep)"
has "the account is disabled" "disabled=1" "$(vm "php $H/dump_user.php $IDP_USER")"
LINE=$(audit account_inactive_disabled)
has "audited with the last login and the limit" "event=account_inactive_disabled provider=$PROVIDER user=$IDP_USER last_login=$(date -u -d @$OLD +%Y-%m-%d) days=30 sessions_ended=" "$LINE"
hasnt "having ended its sessions (every one this account still had)" "sessions_ended=0" "$LINE"
authed "$W/jar-b1" && ko "its session was ended (still live)" || ok "its session was ended"

echo ">>> B4: the person comes back and the IdP still lets them in"
check "login -> 302" 302 "$(login "$W/jar-b4")"
has "the account is enabled again" "disabled=0" "$(vm "php $H/dump_user.php $IDP_USER")"
has "audited as re-enabled" "event=account_reenabled user=$IDP_USER" "$(audit account_reenabled)"
authed "$W/jar-b4" && ok "the new session is live" || ko "the new session is live"
set_field "$PROVIDER" sso_inactive_days=

# --- C. e-mail domains --------------------------------------------------------------
echo ">>> C1: the login page"
hasnt "no e-mail box while no provider lists a domain" "/api/sso/discovery/login" "$(curl -sk "$GUI/")"
set_field "$PROVIDER" sso_email_domains=example.com
has "the box appears once one does" 'action="/api/sso/discovery/login"' "$(curl -sk "$GUI/")"

echo ">>> C2: the address routes to its provider, with a login_hint"
TO=$(curl -sk -o /dev/null -w '%{redirect_url}' "$GUI/api/sso/discovery/login?email=$IDP_MAIL")
check "the box sends the browser to the provider" \
    "$GUI/api/sso/oidc/login?provider=$PROVIDER&login_hint=$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$IDP_MAIL")" "$TO"
AUTHZ=$(curl -sk -o /dev/null -w '%{redirect_url}' "$TO")
has "the authorization request carries the hint" "login_hint=$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1],safe=""))' "$IDP_MAIL")" "$AUTHZ"
if [ "$IDP" = keycloak ]; then
    has "and Keycloak puts it in its login form" "value=\"$IDP_MAIL\"" "$(curl -sk "$AUTHZ")"
else
    # Authentik accepts the parameter and ignores it: its identification stage starts
    # empty (pending_user_identifier stays null). Nothing for us to check there.
    echo "  (authentik does not prefill from login_hint; skipped)"
fi
check "a sub-domain routes too" "$GUI/api/sso/oidc/login?provider=$PROVIDER&login_hint=x%40eu.example.com" \
    "$(curl -sk -o /dev/null -w '%{redirect_url}' "$GUI/api/sso/discovery/login?email=x@eu.example.com")"
check "an unknown domain is a 404 page" 404 "$(code "$GUI/api/sso/discovery/login?email=x@elsewhere.test")"
has "saying so" "No sign-in for this address" "$(curl -sk "$GUI/api/sso/discovery/login?email=x@elsewhere.test")"
check "an address carrying a line break sends nobody anywhere" "" \
    "$(curl -sk -o /dev/null -w '%{redirect_url}' "$GUI/api/sso/discovery/login?email=x%0d%0aSet-Cookie:%20a=b@example.com")"

echo ">>> C3: the whole ceremony, started from the box"
reset_users
check "login from the e-mail box -> 302" 302 "$(login "$W/jar-c3" --start-url "$GUI/api/sso/discovery/login?email=$IDP_MAIL")"
authed "$W/jar-c3" && ok "the session is live" || ko "the session is live"

echo ">>> C4: the captive portal's box"
check "the portal is told to show the box" True "$(curl -sk "$GUI/api/sso/portal/providers" | json 'd["discovery"]')"
check "the portal is told which provider" "$PROVIDER oidc" \
    "$(curl -sk "$GUI/api/sso/portal/discover?email=$IDP_MAIL" | json 'd["provider"] + " " + d["type"]')"
check "an unknown domain is an answer, not a redirect" failed "$(curl -sk "$GUI/api/sso/portal/discover?email=x@elsewhere.test" | json 'd["status"]')"
set_field "$PROVIDER" sso_email_domains=
hasnt "cleared, the box goes away" "/api/sso/discovery/login" "$(curl -sk "$GUI/")"

# --- E. IdP reachability --------------------------------------------------------
echo ">>> E1: an IdP that refuses connections"
# Port 1 on the host: a real network failure (connection refused), not a stub.
DOWN_BODY=$(python3 -c 'import json,sys; print(json.dumps({"server": {"type": "oidc", "name": "e2e-down",
    "sso_issuer": "https://keycloak.test:1/realms/none", "sso_client_id": "x", "sso_client_secret": "x",
    "sso_base_url": sys.argv[1]}}))' "$GUI")
check "a provider pointing nowhere is added" ok "$(apip /api/sso/servers/add "$DOWN_BODY" | json 'd["status"]')"
vm "rm -f /var/db/os-sso/run/idp-health.json" >/dev/null
has "the first failed probe is not an outage" "0 down" "$(sweep)"
check "only failing" failing "$(api /api/sso/diagnostics/providers | json '[p["health"]["state"] for p in d["providers"] if p["name"]=="e2e-down"][0]')"
check "the real Keycloak answers" up "$(api /api/sso/diagnostics/providers | json '[p["health"]["state"] for p in d["providers"] if p["name"]=="'"$PROVIDER"'"][0]')"
has "the second one is" "1 down" "$(sweep)"
has "logged as idp_unreachable, with the network error" "event=idp_unreachable provider=e2e-down error=" "$(audit idp_unreachable)"
check "the dashboard shows it" e2e-down "$(api /api/sso/diagnostics/summary | json '[i["provider"] for i in d["idps_down"]][0]')"
check "and counts it among the alerts" 1 "$(api /api/sso/diagnostics/summary | json 'd["counts"]["idp_unreachable"] >= 1 and 1')"
downs() { vm "cat /var/log/audit/audit_*.log | grep -c \"event=idp_unreachable provider=e2e-down\"" | tail -1; }
BEFORE=$(downs)
sweep >/dev/null
check "still down is not said again" "$BEFORE" "$(downs)"

echo ">>> E2: the IdP answers again"
check "pointed at the real Keycloak" ok "$(apip /api/sso/servers/set/e2e-down "{\"server\":{\"sso_issuer\":\"$ISSUER\"}}" | json 'd["status"]')"
has "the next sweep finds nothing down" "0 down" "$(sweep)"
has "logged as idp_recovered" "event=idp_recovered provider=e2e-down down_for=" "$(audit idp_recovered)"
check "the dashboard drops it" 0 "$(api /api/sso/diagnostics/summary | json 'len(d["idps_down"])')"
apip /api/sso/servers/del/e2e-down '{}' >/dev/null

reset_users
vm "php -r 'require \"script/load_phalcon.php\"; \$m = new OPNsense\\Auth\\User(); foreach (\$m->user->iterateItems() as \$k => \$u) { if ((string)\$u->name === \"apiprobe\") { \$m->user->del(\$k); } } \$m->serializeToConfig(false, true); OPNsense\\Core\\Config::getInstance()->save();'" >/dev/null

echo ""
echo "=== features: $pass passed, $fail failed ==="
[ "$fail" -eq 0 ]
