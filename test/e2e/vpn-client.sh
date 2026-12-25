#!/usr/bin/env bash
# OpenVPN deferred web-auth with a REAL client, driven from the host.
#
# test/e2e/vpn.sh exercises the two scripts in isolation; this one puts an actual
# OpenVPN client in front of them: connect, get deferred, complete the SSO login in
# the "browser", and check the tunnel comes up.
#
# The client runs with `dev null` because bringing up a tun device needs root and the
# tunnel payload is not what is under test -- the authentication handshake is.
#
# Prerequisites: `openvpn` on the host, the lab VPN server started in the VM
#   (vagrant ssh -c 'sudo sh /home/vagrant/os-sso/test/vagrant/setup-vpn-server.sh'),
# and vpn.conf pointing at a working provider (System > Access > SSO VPN web-auth).
#
# Usage: SSO_GUI_PORT=8444 ./vpn-client.sh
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
W=$(mktemp -d)
pass=0; fail=0

restore_provider() { :; }   # replaced below once the previous value is known
cleanup() {
    [ -f "$W/vpn.pid" ] && kill "$(cat "$W/vpn.pid")" 2>/dev/null
    restore_provider
    rm -rf "$W"
}
trap cleanup EXIT

ok()   { echo "  PASS $1"; pass=$((pass+1)); }
ko()   { echo "  FAIL $1"; fail=$((fail+1)); }
vm()   { vagrant ssh -c "sudo sh -c '$1'" 2>/dev/null | tr -d '\r'; }

echo "=== os-sso OpenVPN web-auth with a real client (idp=$IDP) ==="

# 77: skipped, not passed -- run-all.sh reports it as such rather than as a pass.
command -v openvpn >/dev/null || { echo "  SKIP openvpn is not installed on the host"; exit 77; }

# Point the VPN web-auth setting at the provider under test and re-render vpn.conf: the
# server hands the client a WEB_AUTH url built from that setting, so a suite driving one
# IdP against a setting naming another logs in at the wrong door. Restored on exit.
PREV_PROVIDER=$(vm "php /home/vagrant/os-sso/test/vagrant/dump_vpn_settings.php provider")
if [ "$PREV_PROVIDER" != "$PROVIDER" ]; then
    echo ">>> pointing VPN web-auth at '$PROVIDER' (was '$PREV_PROVIDER')"
    vm "php /home/vagrant/os-sso/test/vagrant/set_vpn_settings.php provider=$PROVIDER" >/dev/null
    restore_provider() {
        [ -n "$PREV_PROVIDER" ] && \
            vm "php /home/vagrant/os-sso/test/vagrant/set_vpn_settings.php provider=$PREV_PROVIDER" >/dev/null
    }
else
    restore_provider() { :; }
fi

echo ">>> fetching the lab client profile"
vm "cat /usr/local/etc/sso/client.ovpn" > "$W/client.ovpn"
if ! grep -q '^remote ' "$W/client.ovpn"; then
    echo "  FAIL no client profile in the VM (run vagrant/setup-vpn-server.sh first)"
    exit 1
fi
# The tunnel and the browser must reach the firewall over the SAME path: os-sso only
# releases the tunnel when the browser completing the login comes from the VPN
# client's own address. Connecting over NAT while browsing over host-only (or the
# reverse) is two different source IPs, and the verdict is correctly refused.
VPN_REMOTE=${VPN_REMOTE:-$(printf '%s' "$GUI" | sed -e 's#^https\?://##' -e 's#[:/].*##')}
{
    sed "s/^remote .*/remote $VPN_REMOTE 1194/" "$W/client.ovpn"
    # OpenVPN Connect advertises this natively; the CLI has to be told, otherwise the
    # hook denies the connection (by design -- there would be no browser to drive).
    printf '\nsetenv IV_SSO webauth\nauth-user-pass %s/creds\nauth-retry none\n' "$W"
} > "$W/client-webauth.ovpn"
echo "    connecting to $VPN_REMOTE (same path as the browser)"
printf '%s\nunused\n' "$IDP_USER" > "$W/creds"

vm "rm -f /var/db/os-sso/ratelimit/*.json" >/dev/null

echo ">>> connecting (expect the server to defer)"
openvpn --config "$W/client-webauth.ovpn" --dev null --verb 4 --log "$W/vpn.log" \
        --connect-retry-max 1 --tls-exit &
echo $! > "$W/vpn.pid"

for _ in $(seq 1 30); do
    grep -q 'WEB_AUTH::' "$W/vpn.log" 2>/dev/null && break
    sleep 1
done

if grep -q 'AUTH_PENDING received' "$W/vpn.log" 2>/dev/null; then
    ok "server deferred the connection (AUTH_PENDING)"
else
    ko "no AUTH_PENDING from the server"
fi

URL=$(grep -o "WEB_AUTH::[^']*" "$W/vpn.log" | head -1 | sed 's/WEB_AUTH:://')
case "$URL" in
    "$GUI"/api/sso/*login*vpn=*) ok "client received a WEB_AUTH url with a session id" ;;
    *) ko "unexpected WEB_AUTH url ($URL)"; echo ">>> RESULT: $pass passed, $((fail)) failed"; exit 1 ;;
esac

echo ">>> completing the login in the browser"
BODY=$(python3 lib/idp_login.py --gui "$GUI" --provider "$PROVIDER" --protocol oidc \
    --idp "$IDP" --user "$IDP_USER" --password "$IDP_PASS" --jar "$W/jar" \
    --start-url "$URL" --body "$W/done.html" | tail -1)
[ "$BODY" = "200" ] && ok "the SSO login returned the VPN confirmation page" \
    || ko "login returned $BODY"
grep -q 'VPN authorized' "$W/done.html" 2>/dev/null && ok "page confirms the tunnel is authorized" \
    || ko "unexpected confirmation page"

echo ">>> waiting for the tunnel"
for _ in $(seq 1 30); do
    grep -q 'Initialization Sequence Completed' "$W/vpn.log" 2>/dev/null && break
    sleep 1
done
grep -q 'Initialization Sequence Completed' "$W/vpn.log" \
    && ok "tunnel established after the browser login" \
    || ko "the tunnel never came up ($(grep -c AUTH_FAILED "$W/vpn.log") AUTH_FAILED lines)"

kill "$(cat "$W/vpn.pid")" 2>/dev/null; rm -f "$W/vpn.pid"

# --- a client with no browser: the device flow ---------------------------------------
# Same server, same profile, but the client advertises only crtext: it is shown a page
# and a code instead of a URL to open, and the tunnel comes up once someone approves
# the code at the IdP -- here from another "device" (a second HTTP session).
device_attempt() { # <log> -> prints the verification link the client was shown
    sed -e '/^setenv IV_SSO/d' "$W/client-webauth.ovpn" > "$W/client-device.ovpn"
    printf '\nsetenv IV_SSO crtext\n' >> "$W/client-device.ovpn"
    openvpn --config "$W/client-device.ovpn" --dev null --verb 4 --log "$1" \
            --connect-retry-max 1 --tls-exit &
    echo $! > "$W/vpn.pid"
    for _ in $(seq 1 30); do
        grep -q 'CR_TEXT:' "$1" 2>/dev/null && break
        sleep 1
    done
    grep -o 'CR_TEXT:[^:]*:.*' "$1" | head -1 | grep -oE 'https://[^ ]*[?&](user_code|code)=[A-Za-z0-9-]+'
}

echo ">>> case device: a client without a browser signs in with a device code"
vm "php /home/vagrant/os-sso/test/vagrant/set_vpn_settings.php device_flow=1" >/dev/null
LINK=$(device_attempt "$W/vpn-device.log")
case "$LINK" in
    https://*code=*) ok "the client is shown a page and a code" ;;
    *) ko "no device code in the client's log ($(grep -c AUTH_FAILED "$W/vpn-device.log") AUTH_FAILED lines)" ;;
esac
if [ -n "$LINK" ]; then
    STATUS=$(python3 lib/kc_device.py "$LINK" "$IDP_USER" "$IDP_PASS" --idp "$IDP" 2>"$W/device.err")
    [ "$STATUS" = "200" ] && ok "the code is approved at the IdP from another device" \
        || ko "approval returned $STATUS ($(cat "$W/device.err"))"
    for _ in $(seq 1 30); do
        grep -q 'Initialization Sequence Completed' "$W/vpn-device.log" 2>/dev/null && break
        sleep 1
    done
    grep -q 'Initialization Sequence Completed' "$W/vpn-device.log" \
        && ok "the tunnel comes up without the client opening anything" \
        || ko "the tunnel never came up after the approval"
fi
kill "$(cat "$W/vpn.pid")" 2>/dev/null; rm -f "$W/vpn.pid"

echo ">>> case device: a code refused at the IdP refuses the tunnel at once"
if [ "$IDP" != keycloak ]; then
    # The Authentik lab authorizes through implicit consent: there is no screen on which
    # to say no, so a refusal cannot be played there.
    echo "  SKIP refusal: $IDP's lab flow has no consent screen to refuse on"
    LINK=skip
else
    LINK=$(device_attempt "$W/vpn-deny.log")
fi
if [ "$LINK" = skip ]; then
    :
elif [ -n "$LINK" ]; then
    python3 lib/kc_device.py "$LINK" "$IDP_USER" "$IDP_PASS" deny >/dev/null 2>&1
    for _ in $(seq 1 30); do
        grep -q 'AUTH_FAILED' "$W/vpn-deny.log" 2>/dev/null && break
        sleep 1
    done
    grep -q 'AUTH_FAILED' "$W/vpn-deny.log" && ok "the client is told AUTH_FAILED" \
        || ko "no AUTH_FAILED after the refusal"
else
    ko "no device code the second time"
fi
kill "$(cat "$W/vpn.pid")" 2>/dev/null; rm -f "$W/vpn.pid"

echo ">>> case device: without the profile setting, a crtext-only client is refused"
vm "php /home/vagrant/os-sso/test/vagrant/set_vpn_settings.php device_flow=0" >/dev/null
LINK=$(device_attempt "$W/vpn-off.log")
[ -z "$LINK" ] && grep -q 'AUTH_FAILED' "$W/vpn-off.log" && ok "refused, no device code" \
    || ko "a crtext-only client got through without the setting ($LINK)"
kill "$(cat "$W/vpn.pid")" 2>/dev/null; rm -f "$W/vpn.pid"

echo ""
echo ">>> RESULT: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
