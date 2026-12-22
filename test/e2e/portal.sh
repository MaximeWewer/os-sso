#!/usr/bin/env bash
# Captive Portal SSO from the client's side, driven from the host.
#
# test/e2e/cp.sh calls the authorizer directly to exercise its gates; this one walks
# the path a captive client actually walks: the portal login link, the IdP, and back
# to a confirmation page -- with the client's own address authorized in the zone.
#
# Prerequisites: a captive portal zone bound to the SSO provider (test/e2e/cp.sh
# creates zone 0 bound to "keycloak"), a running VM, and an IdP stack.
#
# Usage: SSO_GUI_PORT=8444 ./portal.sh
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
# The lab can be reached two ways: the NAT-forwarded port, or the host-only address
# (test/Vagrantfile). SSO_GUI_URL picks, the host-only one by default (what
# register-authservers.sh registers); it must match the provider Base URL, or the
# callback lands on a different origin than the login and the session is not found.
GUI="${SSO_GUI_URL:-https://192.168.60.10}"
IDP="${IDP:-keycloak}"
PROVIDER="${SSO_PROVIDER:-keycloak}"
IDP_USER="${IDP_USER:-kctest}"
IDP_PASS="${IDP_PASS:-Test12345!}"
# A zone bound to the provider under test: the zone<->provider binding is a gate, so
# a zone that lists another provider would (correctly) refuse this login.
ZONE=""
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
pass=0; fail=0

ok()   { echo "  PASS $1"; pass=$((pass+1)); }
ko()   { echo "  FAIL $1"; fail=$((fail+1)); }
check(){ [ "$2" = "$3" ] && ok "$1 ($3)" || ko "$1 (expected $2, got $3)"; }
vm()   { vagrant ssh -c "sudo sh -c '$1'" 2>/dev/null | tr -d '\r'; }

portal_login() { # $1 = zone, $2 = original destination, $3 = body file
    python3 lib/idp_login.py --gui "$GUI" --provider "$PROVIDER" --protocol oidc \
        --idp "$IDP" --user "$IDP_USER" --password "$IDP_PASS" --jar "$W/jar" \
        --start-url "$GUI/api/sso/oidc/login?provider=$PROVIDER&cp=$1&cpurl=$2" \
        --body "$3" | tail -1
}

echo "=== os-sso Captive Portal from a client browser ($GUI, idp=$IDP) ==="

ZONE=$(vm "env CP_DESC=sso-portal-$PROVIDER CP_AUTH=$PROVIDER php /home/vagrant/os-sso/test/vagrant/add_cp_zone.php")
case "$ZONE" in
    [0-9]*) echo ">>> using captive portal zone $ZONE (bound to $PROVIDER)" ;;
    *) echo "  FAIL could not create a captive portal zone ($ZONE)"; exit 1 ;;
esac

echo ">>> case 1: the portal page lists the SSO providers"
curl -sk -o "$W/prov.json" "$GUI/api/sso/portal/providers"
grep -q 'login_uri' "$W/prov.json" && ok "providers endpoint answers the portal" \
    || ko "no providers ($(head -c 120 "$W/prov.json"))"

echo ">>> case 2: a real SSO login authorizes this client in the zone"
vm "rm -f /var/db/os-sso/ratelimit/*.json" >/dev/null
check "login ends on the portal confirmation page" 200 \
    "$(portal_login "$ZONE" 'example.com/welcome' "$W/done.html")"
grep -q 'Connected' "$W/done.html" 2>/dev/null && ok "page confirms network access" \
    || ko "unexpected confirmation page"
grep -q 'http://example.com/welcome' "$W/done.html" 2>/dev/null \
    && ok "the original destination is offered as a link" \
    || ko "the destination was not carried through"
# Match this zone specifically rather than the last authorization in a log every
# other suite also writes to. grep -av COMMAND: sudo logs our own probe into the
# very file we are reading.
# syslog-ng writes asynchronously, so the line can land a moment after the confirmation
# page: give it a few seconds before calling it missing. And read the audit log too: the
# WebGUI's php-cgi worker keeps whatever syslog facility core last opened in it, so the
# same line goes out as auth (audit log, at once) or user (system log, later) depending
# on what that worker handled before.
for _ in 1 2 3 4 5 6 7 8 9 10; do
    HITS=$(vm "grep -ah os-sso /var/log/system/system_*.log /var/log/audit/audit_*.log | grep -av COMMAND | grep -ac \"in zone $ZONE from\"")
    [ "${HITS:-0}" -gt 0 ] 2>/dev/null && break
    sleep 1
done
[ "${HITS:-0}" -gt 0 ] 2>/dev/null \
    && ok "the firewall logged the authorization for zone $ZONE" \
    || ko "no authorization for zone $ZONE in the log (hits=$HITS)"

echo ">>> case 3: an unbound zone is refused"
# Zone 9 does not exist in the lab, so the zone lookup itself must reject it.
check "unknown zone refused" 400 "$(portal_login 9 '' "$W/nope.html")"

echo ">>> case 4: a crafted destination cannot retarget the bounce"
vm "rm -f /var/db/os-sso/ratelimit/*.json" >/dev/null
portal_login "$ZONE" 'javascript:alert(1)' "$W/evil.html" >/dev/null
grep -q 'javascript:' "$W/evil.html" 2>/dev/null \
    && ko "a javascript: destination survived into the page" \
    || ok "the javascript: destination was dropped"

# Leave the LAN interface un-intercepted for the next suite (see disable_cp_zones.php).
echo ">>> case 5: a portal client is revoked, not only a WebGUI session"
# The gap this closes: a back-channel logout, a SCIM deactivation or the End button used
# to end WebGUI sessions and leave the person on the wifi. The grant is recorded like any
# other access, so ending it disconnects the portal session too.
vm "rm -f /var/db/os-sso/ratelimit/*.json" >/dev/null
portal_login "$ZONE" '' "$W/again.html" >/dev/null
# Anchor on the session the zone actually holds, not on the newest record: several
# logins in this suite share a client IP (and a second), so "the last grant written" is
# not necessarily the one still live.
# The newest session this provider authorized: a lab zone routinely still holds a
# client from an earlier run, and picking the first row of the list is how a passing
# case turns intermittent.
CPSESSION=$(vm "configctl captiveportal list_clients $ZONE" | python3 -c '
import json, sys
rows = [r for r in json.load(sys.stdin) if r.get("authenticated_via") == "'"$PROVIDER"'"]
print(max(rows, key=lambda r: r.get("startTime", 0))["sessionId"] if rows else "")
')
[ -n "$CPSESSION" ] && ok "the client is authorized in the zone" \
    || ko "no captive-portal session in zone $ZONE"
vm "php /home/vagrant/os-sso/test/vagrant/dump_grants.php portal" | awk '{print $3}' \
    | grep -qF "$CPSESSION" \
    && ok "and that session is recorded as a revocable grant" \
    || ko "the live portal session is not in the registry"
# Ending it goes through the same registry call every revocation path uses.
ENDED=$(vm "php /home/vagrant/os-sso/test/vagrant/revoke_grants.php portal")
[ "${ENDED:-0}" -gt 0 ] 2>/dev/null && ok "the grant was revoked ($ENDED)" \
    || ko "nothing was revoked (got '$ENDED')"
sleep 1
vm "configctl captiveportal list_clients $ZONE" | grep -qF "$CPSESSION" \
    && ko "the portal session survived the revocation" \
    || ok "the captive-portal client was disconnected from the network"

vm "php /home/vagrant/os-sso/test/vagrant/disable_cp_zones.php" >/dev/null 2>&1
vm "configctl captiveportal reconfigure" >/dev/null 2>&1

echo ""
echo ">>> RESULT: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
