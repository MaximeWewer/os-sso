#!/usr/bin/env bash
# SCIM 2.0 provisioning end-to-end, driven from the host.
#
# The headline case is the last one: a user logs in over SSO, the directory then says
# "active: false", and the open session dies. That is the gap SCIM exists to close --
# without it a revoked account keeps its session until it idles out, because a
# login-driven plugin only hears about revocations when someone tries to log in.
#
# Prerequisites: a running VM and an SSO provider with SCIM enabled. The suite sets
# the token and the source allowlist itself.
#
# Usage: SSO_GUI_URL=https://192.168.60.10 ./scim.sh
set -uo pipefail
# Work from this script's own directory whatever the caller's: every path below is
# relative to it (lib/, ../idp/), and the suites are started both from here and from
# run-all.sh. CDPATH= so a CDPATH in the environment cannot land us somewhere else, and
# -- so a path beginning with "-" is not read as an option. A symlink is followed where
# readlink can (GNU and FreeBSD both do), otherwise the guard below says so plainly.
self=$0
[ -L "$self" ] && self=$(readlink -f -- "$self" 2>/dev/null || printf '%s' "$self")
cd "$(CDPATH= cd -- "$(dirname -- "$self")" && pwd)" || exit 1

# Fail loudly if the ceremony driver is missing. Every login below reports only the HTTP
# status it got, so an absent driver used to surface as an empty status with no clue.
[ -r lib/idp_login.py ] || {
    echo "FATAL: lib/idp_login.py not found next to $self" >&2
    exit 1
}

PORT="${SSO_GUI_PORT:-8443}"
GUI="${SSO_GUI_URL:-https://192.168.60.10}"
IDP="${IDP:-keycloak}"
PROVIDER="${SSO_PROVIDER:-keycloak}"
IDP_USER="${IDP_USER:-kctest}"
IDP_PASS="${IDP_PASS:-Test12345!}"
BASE="$GUI/api/sso/scim"
TOKEN="${SCIM_TOKEN:-os-sso-e2e-token-$(head -c 24 /dev/urandom | base64 | tr -d '=+/')}"
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
pass=0; fail=0

ok()   { echo "  PASS $1"; pass=$((pass+1)); }
ko()   { echo "  FAIL $1"; fail=$((fail+1)); }
check(){ [ "$2" = "$3" ] && ok "$1 ($3)" || ko "$1 (expected $2, got $3)"; }
has()  { case "$3" in *"$2"*) ok "$1" ;; *) ko "$1 (no '$2' in: $(printf '%s' "$3" | head -c 300))" ;; esac; }
vm()   { vagrant ssh -c "sudo sh -c '$1'" 2>/dev/null | tr -d '\r'; }
set_provider() { vm "php /home/vagrant/os-sso/test/vagrant/set_authserver.php $PROVIDER $*" >/dev/null; }

AUTH="Authorization: Bearer $TOKEN"
CT='Content-Type: application/scim+json'
code() { curl -sk -o "$W/out" -w '%{http_code}' -m 15 "$@"; }
body() { cat "$W/out"; }
json() { python3 -c "import json,sys;d=json.load(open('$W/out'));print(eval('d'+sys.argv[1]))" "$1" 2>/dev/null; }

echo "=== os-sso SCIM end-to-end ($BASE, provider=$PROVIDER) ==="

echo ">>> enabling SCIM on '$PROVIDER'"
# The source allowlist is mandatory, so the baseline has to name one. 0.0.0.0/0
# stands in for "wherever this suite runs from"; case 2 exercises the real thing.
ANY_SOURCE='0.0.0.0/0,::/0'
set_provider "sso_scim_enabled=1 sso_scim_token=$TOKEN sso_scim_trusted=$ANY_SOURCE"
vm "rm -f /var/db/os-sso/ratelimit/*.json" >/dev/null

# --- 1. discovery + authentication ----------------------------------------------
echo ">>> case 1: discovery and authentication"
check "no token is refused" 401 "$(code "$BASE/ServiceProviderConfig")"
check "a wrong token is refused" 401 "$(code -H 'Authorization: Bearer wrong' "$BASE/ServiceProviderConfig")"
check "ServiceProviderConfig" 200 "$(code -H "$AUTH" "$BASE/ServiceProviderConfig")"
grep -q '"patch":{"supported":true}' "$W/out" && ok "advertises PATCH support" || ko "ServiceProviderConfig content"
check "ResourceTypes" 200 "$(code -H "$AUTH" "$BASE/ResourceTypes")"
check "Schemas" 200 "$(code -H "$AUTH" "$BASE/Schemas")"

echo ">>> case 2: the source allowlist bounds who may use the token"
set_provider "sso_scim_trusted=203.0.113.0/24"
check "valid token from an untrusted source is refused" 401 "$(code -H "$AUTH" "$BASE/ServiceProviderConfig")"
# Empty means "nobody", not "anybody": the allowlist is part of the credential.
set_provider "sso_scim_trusted="
check "valid token with no allowlist configured is refused" 401 "$(code -H "$AUTH" "$BASE/ServiceProviderConfig")"
set_provider "sso_scim_trusted=$ANY_SOURCE"
check "accepted again once the source is allowed" 200 "$(code -H "$AUTH" "$BASE/ServiceProviderConfig")"

# --- 3. user lifecycle -----------------------------------------------------------
echo ">>> case 3: user lifecycle"
# scim.alice too: this suite creates it, so a leftover from a previous run would
# make the "already exists" cases pass or fail for the wrong reason.
vm "env RESET_USERS=jwtuser,grpprobe,kctest,cptester,akadmin,scim.alice php /home/vagrant/os-sso/test/vagrant/reset_sso_users.php" >/dev/null
NEW='{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"scim.alice",
      "externalId":"ext-alice-1","active":true,"name":{"givenName":"Alice","familyName":"Martin"},
      "emails":[{"value":"alice@example.com","primary":true}]}'
check "POST /Users creates" 201 "$(code -H "$AUTH" -H "$CT" -X POST "$BASE/Users" -d "$NEW")"
UID_=$(json "['id']")
[ -n "$UID_" ] && ok "the response carries an id ($UID_)" || ko "no id in the created resource"
vm "php /home/vagrant/os-sso/test/vagrant/dump_user.php scim.alice" | grep -q 'disabled=0' \
    && ok "the account exists and is enabled in config.xml" || ko "account not created"
check "GET /Users/{id}" 200 "$(code -H "$AUTH" "$BASE/Users/$UID_")"
check "a second POST is a conflict" 409 "$(code -H "$AUTH" -H "$CT" -X POST "$BASE/Users" -d "$NEW")"

echo ">>> case 4: search"
code -H "$AUTH" -G "$BASE/Users" --data-urlencode 'filter=userName eq "scim.alice"' >/dev/null
[ "$(json "['totalResults']")" = "1" ] && ok "filter on userName" || ko "filter on userName ($(head -c 120 "$W/out"))"
code -H "$AUTH" -G "$BASE/Users" --data-urlencode 'filter=externalId eq "ext-alice-1"' >/dev/null
[ "$(json "['totalResults']")" = "1" ] && ok "filter on externalId" || ko "filter on externalId"
check "an unsupported filter is refused" 400 \
    "$(code -H "$AUTH" -G "$BASE/Users" --data-urlencode 'filter=userType co "x"')"
grep -q 'invalidFilter' "$W/out" && ok "refusal carries scimType invalidFilter" || ko "no scimType on the error"
# count=0 is how a client sizes a sync before walking it: the total, and no rows.
code -H "$AUTH" -G "$BASE/Users" --data-urlencode 'count=0' >/dev/null
[ "$(json "['itemsPerPage']")" = "0" ] && ok "count=0 returns no resources" \
    || ko "count=0 returned $(json "['itemsPerPage']") resource(s)"
[ "$(json "['totalResults']")" -ge 1 ] && ok "count=0 still reports the total" \
    || ko "count=0 lost totalResults"

echo ">>> case 5: PATCH and DELETE"
check "PATCH active=false" 200 "$(code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Users/$UID_" \
    -d '{"Operations":[{"op":"replace","path":"active","value":false}]}')"
vm "php /home/vagrant/os-sso/test/vagrant/dump_user.php scim.alice" | grep -q 'disabled=1' \
    && ok "the account is disabled in config.xml" || ko "account still enabled"
check "PATCH active=true" 200 "$(code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Users/$UID_" \
    -d '{"Operations":[{"op":"replace","path":"active","value":true}]}')"
check "PATCH displayName" 200 "$(code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Users/$UID_" \
    -d '{"Operations":[{"op":"replace","path":"displayName","value":"Alice M."}]}')"
[ "$(json "['displayName']")" = "Alice M." ] && ok "displayName updated" || ko "displayName not updated"
check "DELETE deactivates" 204 "$(code -H "$AUTH" -X DELETE "$BASE/Users/$UID_")"
vm "php /home/vagrant/os-sso/test/vagrant/dump_user.php scim.alice" | grep -q 'disabled=1' \
    && ok "DELETE disabled the account instead of removing it" || ko "DELETE did not disable"
vm "php /home/vagrant/os-sso/test/vagrant/dump_user.php scim.alice" | grep -q 'uid=' \
    && ok "the account still exists (rules and keys survive)" || ko "the account was removed"

# --- 6. the guards ---------------------------------------------------------------
echo ">>> case 6: privileged accounts are out of reach"
# 404, not 403: an account os-sso does not own is not addressable over SCIM at all, so
# the response says nothing about whether it exists. uids run sequentially from nextuid,
# and a 403 here would have turned /Users/<n> into an enumeration of every local account
# on the firewall -- root included.
check "PATCH on uid 0 is not addressable" 404 "$(code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Users/0" \
    -d '{"Operations":[{"op":"replace","path":"active","value":false}]}')"
check "DELETE on uid 0 is not addressable" 404 "$(code -H "$AUTH" -X DELETE "$BASE/Users/0")"
grep -q 'not found' "$W/out" && ok "the refusal does not confirm the account exists" \
    || ko "the refusal leaked something ($(head -c 120 "$W/out"))"
check "POST colliding with a local account is refused" 403 \
    "$(code -H "$AUTH" -H "$CT" -X POST "$BASE/Users" -d '{"userName":"root","externalId":"ext-evil"}')"
vm "php /home/vagrant/os-sso/test/vagrant/dump_user.php root" | grep -q 'disabled=0' \
    && ok "root is untouched" || ko "root was modified"

echo ">>> case 7: groups take membership, nothing else"
GID=$(vm "php /home/vagrant/os-sso/test/vagrant/add_group.php vpnusers")
code -H "$AUTH" -G "$BASE/Groups" --data-urlencode 'filter=displayName eq "vpnusers"' >/dev/null
[ "$(json "['totalResults']")" = "1" ] && ok "the group is listed (gid $GID)" || ko "group not listed"
check "POST /Groups is refused" 403 "$(code -H "$AUTH" -H "$CT" -X POST "$BASE/Groups" -d '{"displayName":"x"}')"
check "DELETE /Groups is refused" 403 "$(code -H "$AUTH" -X DELETE "$BASE/Groups/$GID")"
check "add a member" 200 "$(code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Groups/$GID" \
    -d "{\"Operations\":[{\"op\":\"add\",\"path\":\"members\",\"value\":[{\"value\":\"$UID_\"}]}]}")"
vm "php /home/vagrant/os-sso/test/vagrant/dump_user.php scim.alice" | grep -q 'vpnusers' \
    && ok "membership written to config.xml" || ko "membership not written"
check "remove the member" 200 "$(code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Groups/$GID" \
    -d "{\"Operations\":[{\"op\":\"remove\",\"path\":\"members[value eq \\\"$UID_\\\"]\"}]}")"
vm "php /home/vagrant/os-sso/test/vagrant/dump_user.php scim.alice" | grep -qv 'vpnusers' \
    && ok "membership removed" || ko "membership still there"
ADMINS=$(vm "php /home/vagrant/os-sso/test/vagrant/dump_group.php admins")
check "a privileged group refuses membership from SCIM" 403 \
    "$(code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Groups/$ADMINS" \
    -d "{\"Operations\":[{\"op\":\"add\",\"path\":\"members\",\"value\":[{\"value\":\"$UID_\"}]}]}")"

echo ">>> case 7b: a provider allowed to create groups"
# Entra's group provisioning and Okta's Push Groups create the groups they push. Off by
# default; once on, a created group starts with no privilege and only its creator may
# rename, replace or delete it -- and only while it still carries none.
check "POST /Groups is still refused while the option is off" 403 \
    "$(code -H "$AUTH" -H "$CT" -X POST "$BASE/Groups" -d '{"displayName":"x"}')"
set_provider "sso_scim_create_groups=1"
check "a directory group is created" 201 "$(code -H "$AUTH" -H "$CT" -X POST "$BASE/Groups" \
    -d "{\"displayName\":\"SCIM Pushed\",\"members\":[{\"value\":\"$UID_\"}]}")"
NEWGID=$(json "['id']")
check "under the name the directory gave it" "SCIM Pushed" "$(json "['displayName']")"
# Members reach /etc/group only for accounts with a shell, which SCIM never grants; the
# group itself does, through core's own sync.
vm "pw groupshow SCIM_Pushed" | grep -q "^SCIM_Pushed:\*:$NEWGID:" \
    && ok "as SCIM_Pushed on the firewall, synced to the system" || ko "SCIM_Pushed not on the system"
check "with no privilege" "" "$(vm "php /home/vagrant/os-sso/test/vagrant/dump_group.php SCIM_Pushed priv" | tr -d '\n')"
code -H "$AUTH" -G "$BASE/Groups" --data-urlencode 'filter=displayName eq "SCIM Pushed"' >/dev/null
check "the directory finds it again by its own name" 1 "$(json "['totalResults']")"
check "a second one is a conflict" 409 "$(code -H "$AUTH" -H "$CT" -X POST "$BASE/Groups" -d '{"displayName":"SCIM Pushed"}')"
check "renamed by its creator" 200 "$(code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Groups/$NEWGID" \
    -d '{"Operations":[{"op":"replace","path":"displayName","value":"SCIM Renamed"}]}')"
check "replaced by PUT" 200 "$(code -H "$AUTH" -H "$CT" -X PUT "$BASE/Groups/$NEWGID" \
    -d '{"displayName":"SCIM Renamed","members":[]}')"
check "a group the operator made is not deleted" 403 "$(code -H "$AUTH" -X DELETE "$BASE/Groups/$GID")"
check "nor renamed" 403 "$(code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Groups/$GID" \
    -d '{"Operations":[{"op":"replace","path":"displayName","value":"stolen"}]}')"
check "its own group is deleted" 204 "$(code -H "$AUTH" -X DELETE "$BASE/Groups/$NEWGID")"
vm "php /home/vagrant/os-sso/test/vagrant/dump_group.php SCIM_Renamed" | grep -q . \
    && ko "the group is still in config.xml" || ok "gone from config.xml"
vm "pw groupshow SCIM_Renamed" | grep -q . && ko "the system group is still there" || ok "and from the system"
set_provider "sso_scim_create_groups="

# --- 8. what SCIM is for ---------------------------------------------------------
echo ">>> case 8: deactivating over SCIM ends the open sessions"
# A non-privileged account, or the guards above would (rightly) refuse to touch it.
set_provider "sso_default_groups= sso_required_groups= sso_deprovision=0"
vm "php /home/vagrant/os-sso/test/vagrant/reset_sso_users.php" >/dev/null
vm "rm -f /var/db/os-sso/ratelimit/*.json" >/dev/null
LOGIN=$(python3 lib/idp_login.py --gui "$GUI" --provider "$PROVIDER" --protocol oidc \
    --idp "$IDP" --user "$IDP_USER" --password "$IDP_PASS" --jar "$W/jar" | tail -1)
check "the user logs in over SSO" 302 "$LOGIN"
LIVE=$(curl -sk -b "$W/jar" -o /dev/null -w '%{http_code}' "$GUI/api/core/menu/search")
[ "$LIVE" = "200" ] && ok "the session is live" || ko "the session is not live ($LIVE)"

SSO_UID=$(vm "php /home/vagrant/os-sso/test/vagrant/dump_user.php $IDP_USER" | sed -n 's/^uid=\([0-9]*\).*/\1/p')
check "SCIM deactivates that account" 200 "$(code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Users/$SSO_UID" \
    -d '{"Operations":[{"op":"replace","path":"active","value":false}]}')"
LIVE=$(curl -sk -b "$W/jar" -o /dev/null -w '%{http_code}' "$GUI/api/core/menu/search")
[ "$LIVE" != "200" ] && ok "the open session was killed by the deactivation" \
    || ko "the session survived the deactivation"
vm "rm -f /var/db/os-sso/ratelimit/*.json" >/dev/null
AGAIN=$(python3 lib/idp_login.py --gui "$GUI" --provider "$PROVIDER" --protocol oidc \
    --idp "$IDP" --user "$IDP_USER" --password "$IDP_PASS" --jar "$W/jar2" | tail -1)
check "and the user can no longer log back in" 400 "$AGAIN"

# --- 9. the real client ----------------------------------------------------------
# Everything above drives our endpoint directly. This drives Authentik's own SCIM
# client against it, which is the only way to know the two actually agree.
if [ "$IDP" = "authentik" ]; then
    echo ">>> case 9: Authentik's own SCIM client provisions and revokes"
    AK_API=http://127.0.0.1:9000/api/v3
    AK_TOK=$(python3 -c "
for line in open('../idp/authentik/.env'):
    if line.startswith('AUTHENTIK_BOOTSTRAP_TOKEN='):
        print(line.split('=', 1)[1].strip()); break
")
    AK_SCIM_TOKEN=$(python3 -c "
for line in open('/tmp/authentik-out.env'):
    if line.startswith('SCIM_TOKEN='):
        print(line.split('=', 1)[1].strip()); break
" 2>/dev/null)
    AK_PK=$(python3 -c "
for line in open('/tmp/authentik-out.env'):
    if line.startswith('SCIM_PROVIDER_PK='):
        print(line.split('=', 1)[1].strip()); break
" 2>/dev/null)
    if [ -z "$AK_TOK" ] || [ -z "$AK_PK" ]; then
        echo "  SKIP Authentik SCIM provider not set up (run idp/authentik/setup.sh)"
    else
        # The firewall has to accept the token Authentik was given, not ours.
        set_provider "sso_scim_token=$AK_SCIM_TOKEN sso_scim_trusted=$ANY_SOURCE"
        ak() { curl -s -H "Authorization: Bearer $AK_TOK" -H 'Content-Type: application/json' "$@"; }
        # A user of its own, so the suite never disables the admin whose token it uses.
        AK_UID=$(ak "$AK_API/core/users/?username=scimprobe" | python3 -c "
import json,sys
r = json.load(sys.stdin)['results']
print(r[0]['pk'] if r else '')")
        if [ -z "$AK_UID" ]; then
            AK_UID=$(ak -X POST "$AK_API/core/users/" \
                -d '{"username":"scimprobe","name":"SCIM Probe","is_active":true,"path":"users"}' \
                | python3 -c "import json,sys;print(json.load(sys.stdin).get('pk',''))")
        fi
        [ -n "$AK_UID" ] && ok "test user exists in Authentik (pk $AK_UID)" || ko "could not create the Authentik user"

        ak -X POST "$AK_API/providers/scim/$AK_PK/sync/object/" \
            -d "{\"sync_object_model\":\"authentik.core.models.User\",\"sync_object_id\":\"$AK_UID\",\"override_dry_run\":true}" >/dev/null
        sleep 2
        vm "php /home/vagrant/os-sso/test/vagrant/dump_user.php scimprobe" | grep -q 'disabled=0' \
            && ok "Authentik provisioned the account on the firewall" \
            || ko "the account was not provisioned ($(vm "php /home/vagrant/os-sso/test/vagrant/dump_user.php scimprobe"))"

        ak -X PATCH "$AK_API/core/users/$AK_UID/" -d '{"is_active":false}' >/dev/null
        ak -X POST "$AK_API/providers/scim/$AK_PK/sync/object/" \
            -d "{\"sync_object_model\":\"authentik.core.models.User\",\"sync_object_id\":\"$AK_UID\",\"override_dry_run\":true}" >/dev/null
        sleep 2
        vm "php /home/vagrant/os-sso/test/vagrant/dump_user.php scimprobe" | grep -q 'disabled=1' \
            && ok "deactivating in Authentik disabled the firewall account" \
            || ko "the deactivation did not reach the firewall"
        ak -X DELETE "$AK_API/core/users/$AK_UID/" >/dev/null
    fi
fi

# --- 9. HA: what SCIM changes reaches the peer -------------------------------------
echo ">>> case 9: a SCIM change reaches the HA peer"
# No second firewall in the lab: a stand-in peer on the host records what it is sent.
HA_PORT="${HA_PORT:-18089}"
HA_PASS="ha-$(head -c 9 /dev/urandom | base64 | tr -d '=+/')"
PEER_LOG="$W/peer.jsonl"; : > "$PEER_LOG"
if (exec 3<>"/dev/tcp/127.0.0.1/$HA_PORT") 2>/dev/null; then
    echo "FATAL: port $HA_PORT is taken; set HA_PORT" >&2; exit 1
fi
python3 lib/fake_ha_peer.py --port "$HA_PORT" --user hauser --password "$HA_PASS" --out "$PEER_LOG" &
PEER_PID=$!
sleep 1
pushes() { local n; n=$(grep -c restore_config_section "$PEER_LOG" 2>/dev/null); echo "${n:-0}"; }
# The last push's view of one account: "<disabled> <authed> <sections>".
last_push() {
    python3 - "$PEER_LOG" "$1" <<'PY'
import json, sys
rows = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
rows = [r for r in rows if r["method"] == "opnsense.restore_config_section"]
if not rows:
    print("none"); sys.exit()
r = rows[-1]; p = r["params"][0]
users = p.get("system", {}).get("user", [])
users = users if isinstance(users, list) else [users]
u = [x for x in users if isinstance(x, dict) and x.get("name") == sys.argv[2]]
print(u[0].get("disabled", "0") if u else "absent", r["authed"],
      ",".join(sorted(p)) + ":" + ",".join(sorted(p.get("system", {}))))
PY
}
wait_pushes() {  # until more than $1 pushes arrived, at most $2 seconds
    for _ in $(seq 1 "$2"); do [ "$(pushes)" -gt "$1" ] && return 0; sleep 1; done; return 1
}

vm "php /home/vagrant/os-sso/test/vagrant/set_hasync.php http://10.0.2.2:$HA_PORT/ rules,users hauser $HA_PASS" >/dev/null
vm "env RESET_USERS=scim.bob php /home/vagrant/os-sso/test/vagrant/reset_sso_users.php" >/dev/null
BOB='{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"scim.bob","externalId":"ext-bob-1","active":true}'
check "POST /Users creates scim.bob" 201 "$(code -H "$AUTH" -H "$CT" -X POST "$BASE/Users" -d "$BOB")"
BOB_ID=$(json "['id']")
wait_pushes 0 40 && ok "the change is pushed to the peer" || ko "nothing reached the peer in 40 s"
check "the account, enabled, with the HA credentials, users, groups and their records only" "0 True OPNsense,system:group,user" "$(last_push scim.bob)"

check "with os-sso's record of it" "$PROVIDER|ext-bob-1" "$(python3 - "$PEER_LOG" <<'PY'
import json, sys
p = json.loads(open(sys.argv[1]).readlines()[-1])["params"][0]
refs = [r for a in p["OPNsense"]["SSO"]["accounts"]["account"] for r in a.get("scim_ref", [])]
print(next((r for r in refs if r.endswith("|ext-bob-1")), "absent"))
PY
)"

N=$(pushes)
check "PATCH active=false" 200 "$(code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Users/$BOB_ID" \
    -d '{"Operations":[{"op":"replace","path":"active","value":false}]}')"
wait_pushes "$N" 40 && ok "the deactivation is pushed" || ko "the deactivation did not reach the peer"
check "the peer receives the account disabled" "1 True OPNsense,system:group,user" "$(last_push scim.bob)"

echo ">>> case 9b: a burst of changes is one push"
sleep 2; N=$(pushes)
for i in 1 2 3 4 5; do
    code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Users/$BOB_ID" \
        -d "{\"Operations\":[{\"op\":\"replace\",\"path\":\"displayName\",\"value\":\"Bob $i\"}]}" >/dev/null
done
wait_pushes "$N" 40
sleep 15
check "five PATCHes, one push" "$((N + 1))" "$(pushes)"

echo ">>> case 9c: a peer that is down"
kill "$PEER_PID" 2>/dev/null; wait "$PEER_PID" 2>/dev/null
check "PATCH active=true" 200 "$(code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Users/$BOB_ID" \
    -d '{"Operations":[{"op":"replace","path":"active","value":true}]}')"
sleep 20
has_line=$(vm "cat /var/log/audit/audit_*.log | grep \"event=ha_sync_failed peer=http://10.0.2.2:$HA_PORT/xmlrpc.php\" | tail -1")
[ -n "$has_line" ] && ok "logged as ha_sync_failed, naming the peer" || ko "no ha_sync_failed line"
N=$(pushes)
python3 lib/fake_ha_peer.py --port "$HA_PORT" --user hauser --password "$HA_PASS" --out "$PEER_LOG" &
PEER_PID=$!
sleep 1
check "the sweeper's retry pushes what stayed pending" pushed "$(vm "configctl sso ha_sync" | grep . | tail -1)"
check "the peer has the account enabled again" "0 True OPNsense,system:group,user" "$(last_push scim.bob)"

echo ">>> case 9d: no push when users and groups are not synchronised"
vm "php /home/vagrant/os-sso/test/vagrant/set_hasync.php http://10.0.2.2:$HA_PORT/ rules hauser $HA_PASS" >/dev/null
N=$(pushes)
code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Users/$BOB_ID" \
    -d '{"Operations":[{"op":"replace","path":"active","value":false}]}' >/dev/null
sleep 15
check "nothing is sent" "$N" "$(pushes)"

echo ">>> case 9e: core's real XML-RPC handler as the peer"
# Core refuses an XML-RPC call from the firewall's own address, so the lab firewall is
# its own peer through a relay on the host: the call arrives from the host's address,
# and core's /xmlrpc.php authenticates it, merges the sections and writes config.xml.
RELAY_PORT="${HA_RELAY_PORT:-18443}"
python3 lib/tcp_relay.py --listen "$RELAY_PORT" --to "${GUI#https://}:443" &
RELAY_PID=$!
sleep 1
HA_KEY=$(vm "php /home/vagrant/os-sso/test/vagrant/api_key.php root" | tail -1)
merges() { vm "grep -l \"Merged system,OPNsense config sections from XMLRPC client\" /conf/backup/config-*.xml /conf/config.xml 2>/dev/null | wc -l" | tr -d " "; }
# sudo logs each command, this grep's own pattern included: count os-sso's lines only.
pushed_to() { vm "grep \"os-sso: pushed users and groups to the HA peer https://10.0.2.2:$RELAY_PORT/xmlrpc.php\" /var/log/system/latest.log | grep -vc \" sudo \"" | tail -1; }
vm "php /home/vagrant/os-sso/test/vagrant/set_hasync.php https://10.0.2.2:$RELAY_PORT/ users ${HA_KEY%%:*} ${HA_KEY#*:}" >/dev/null
M=$(merges); P=$(pushed_to)
code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Users/$BOB_ID" \
    -d '{"Operations":[{"op":"replace","path":"active","value":true}]}' >/dev/null
for _ in $(seq 1 40); do [ "$(pushed_to)" -gt "$P" ] && break; sleep 1; done
check "os-sso pushed to core's handler" "$((P + 1))" "$(pushed_to)"
for _ in $(seq 1 10); do [ "$(merges)" -gt "$M" ] && break; sleep 1; done
[ "$(merges)" -gt "$M" ] && ok "core merged the sections and wrote config.xml" \
    || ko "no 'Merged system,OPNsense config sections from XMLRPC client' revision"
vm "php /home/vagrant/os-sso/test/vagrant/dump_user.php scim.bob" | grep -q 'disabled=0' \
    && ok "the account is still as SCIM left it after the merge" || ko "the merge changed the account"
check "and its IdP binding came through the merge once" 1 \
    "$(vm "xmllint --xpath \"count(//OPNsense/SSO/accounts/account[@user=//system/user[name=\\\"scim.bob\\\"]/@uuid]/scim_ref[.=\\\"$PROVIDER|ext-bob-1\\\"])\" /conf/config.xml")"
sleep 15
check "the merge does not set off another push" "$((P + 1))" "$(pushed_to)"

vm "php /home/vagrant/os-sso/test/vagrant/set_hasync.php https://10.0.2.2:$RELAY_PORT/ users ${HA_KEY%%:*} wrong-secret" >/dev/null
code -H "$AUTH" -H "$CT" -X PATCH "$BASE/Users/$BOB_ID" \
    -d '{"Operations":[{"op":"replace","path":"displayName","value":"Bob refused"}]}' >/dev/null
sleep 15
has "core refusing the credentials is logged" "error=\"the peer refused the HA sync credentials\"" \
    "$(vm "cat /var/log/audit/audit_*.log | grep \"event=ha_sync_failed peer=https://10.0.2.2:$RELAY_PORT\" | tail -1")"
kill "$RELAY_PID" 2>/dev/null; wait "$RELAY_PID" 2>/dev/null

vm "php /home/vagrant/os-sso/test/vagrant/set_hasync.php \"\" \"\" \"\" \"\"" >/dev/null
kill "$PEER_PID" 2>/dev/null; wait "$PEER_PID" 2>/dev/null
vm "env RESET_USERS=scim.bob php /home/vagrant/os-sso/test/vagrant/reset_sso_users.php" >/dev/null

echo ">>> restoring the provider"
set_provider "sso_default_groups=admins sso_scim_enabled=0 sso_scim_token= sso_scim_trusted="
vm "php /home/vagrant/os-sso/test/vagrant/reset_sso_users.php" >/dev/null

echo ""
echo ">>> RESULT: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
