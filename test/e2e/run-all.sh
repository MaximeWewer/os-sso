#!/usr/bin/env bash
# Run every os-sso end-to-end suite and summarise.
#
# Two kinds of suite live here:
#   host-side (oidc.sh, saml.sh) drive a real browser ceremony, so they run where the
#     forwarded WebGUI port and the IdP hostname resolve -- the host;
#   VM-side (jwt.sh, cp.sh, vpn.sh) touch config.xml, configd and the OpenVPN hooks,
#     so they run as root inside the VM.
#
# Usage:
#   SSO_GUI_PORT=8444 ./run-all.sh                 # everything
#   SSO_GUI_PORT=8444 ./run-all.sh oidc saml       # a subset
#   SSO_GUI_PORT=8444 IDP=authentik ./run-all.sh   # against the other IdP
set -uo pipefail
# Work from this script's own directory whatever the caller's: every path below is
# relative to it (lib/, ../idp/), and the suites are started both from here and from
# run-all.sh. CDPATH= so a CDPATH in the environment cannot land us somewhere else, and
# -- so a path beginning with "-" is not read as an option. A symlink is followed where
# readlink can (GNU and FreeBSD both do), otherwise the guard below says so plainly.
self=$0
[ -L "$self" ] && self=$(readlink -f -- "$self" 2>/dev/null || printf '%s' "$self")
cd "$(CDPATH= cd -- "$(dirname -- "$self")" && pwd)" || exit 1

PORT="${SSO_GUI_PORT:-8443}"
GUI_URL="${SSO_GUI_URL:-https://192.168.60.10}"
IDP="${IDP:-keycloak}"
VM_SUITES="jwt cp vpn"
HOST_SUITES="oidc saml portal vpn-client scim features"
WANT="${*:-$HOST_SUITES $VM_SUITES}"
rc=0

# Provider names follow the IdP: the lab registers "<idp>" and "<idp>-saml".
case "$IDP" in
    keycloak)  OIDC_PROVIDER=keycloak;  SAML_PROVIDER=keycloak-saml
               IDP_BASE="https://keycloak.test:9443/realms/opnsense"
               IDP_USER="${KC_USER:-kctest}"; IDP_PASS="${KC_PASS:-Test12345!}"
               IDP_MAIL="${KC_MAIL:-kctest@example.com}" ;;
    authentik) OIDC_PROVIDER=authentik; SAML_PROVIDER=authentik-saml
               IDP_BASE="https://authentik.test:9443"
               IDP_USER="${AK_USER:-akadmin}"; IDP_MAIL="${AK_MAIL:-root@example.com}"
               # Read straight from the stack's .env rather than through a pipeline:
               # the bootstrap password is generated and nobody types it in by hand.
               IDP_PASS="${AK_PASS:-$(python3 -c '
import sys
for line in open("../idp/authentik/.env"):
    if line.startswith("AUTHENTIK_BOOTSTRAP_PASSWORD="):
        print(line.split("=", 1)[1].strip()); break
')}" ;;
    *) echo "unknown IDP '$IDP' (keycloak|authentik)"; exit 1 ;;
esac

# How far the VM clock may be off before it is corrected. The signing checks tolerate
# 60s of skew (OidcProtocol::LEEWAY, and the JWT clock-skew setting), so anything under a
# few seconds is nothing; the margin above that is what a long run can eat into.
CLOCK_TOLERANCE="${SSO_CLOCK_TOLERANCE:-5}"

# Bring the VM clock back in line with the host's.
#
# A VirtualBox guest that was suspended and resumed drifts, and the WAN interface is
# disabled in this lab so its own NTP has no route out. When the drift passes the leeway,
# every browser login fails on the ID token instead of the clock:
#
#   os-sso oidc: Cannot handle token with iat prior to 2026-07-30T12:14:38+00:00
#
# The IdPs run on the host, so the host clock is the reference. Set SSO_SKIP_CLOCK_SYNC=1
# to leave the guest alone.
sync_vm_clock() {
    [ -n "${SSO_SKIP_CLOCK_SYNC:-}" ] && return 0

    local host_epoch vm_epoch drift
    host_epoch=$(date -u +%s)
    vm_epoch=$(vagrant ssh -c 'date -u +%s' 2>/dev/null | tr -d '\r')
    case "$vm_epoch" in
        '' | *[!0-9]*)
            echo ">>> clock: cannot read the VM clock, skipping the check (is the VM up?)"
            return 0
            ;;
    esac

    # Includes the ssh round trip, which is why the tolerance is seconds and not zero.
    drift=$((vm_epoch - host_epoch))
    [ "$drift" -lt 0 ] && drift=$((-drift))
    if [ "$drift" -le "$CLOCK_TOLERANCE" ]; then
        return 0
    fi

    echo ">>> clock: the VM is ${drift}s off the host, resynchronising"
    if vagrant ssh -c "sudo date -u $(date -u +%Y%m%d%H%M.%S)" >/dev/null 2>&1; then
        echo ">>> clock: set from the host"
    else
        echo ">>> clock: WARNING could not set it; logins may fail on token freshness"
    fi
}

# The IdP hostnames the firewall resolves. deploy.sh writes them, and OPNsense
# regenerates /etc/hosts every time it reconfigures an interface -- which the captive
# portal suites do -- so they are gone by the time a later run needs them. Re-asserted
# here, next to the clock fix-up, for the same reason: a lab quirk that otherwise
# surfaces as "Could not resolve host: keycloak.test" behind a generic 400.
assert_idp_hosts() {
    if vagrant ssh -c 'sudo sh -c "for h in authentik.test keycloak.test; do grep -q \$h /etc/hosts || echo \"10.0.2.2 \$h\" >> /etc/hosts; done"' >/dev/null 2>&1; then
        echo ">>> hosts: IdP names present in the VM"
    else
        echo ">>> hosts: WARNING could not assert them; logins may fail to resolve the IdP"
    fi
}

# Make sure the IdP has its realm/providers and the firewall knows them.
#
# The Keycloak stack keeps its database in a volume now, but a volume removed, a stack
# built before it had one, or a host reboot that cleared /tmp/kc-out.env all used to
# leave a run failing every login on "HTTP 404 from .../openid-configuration". Each
# step is idempotent, so this runs every time:
#   - no provider at the IdP: provision it, then re-register on the firewall with
#     FORCE=1 (a fresh realm has a new client secret and new signing keys) and drop
#     the firewall's cached metadata and keys;
#   - provider there but no setup output on the host: re-read it (setup re-uses what
#     exists), and register whatever the firewall is missing.
# SSO_SKIP_IDP_CHECK=1 leaves both alone.
ensure_idp() {
    [ -n "${SSO_SKIP_IDP_CHECK:-}" ] && return 0

    local setup out disco code force=0
    case "$IDP" in
        keycloak)  setup=../idp/keycloak/setup-keycloak.sh; out=/tmp/kc-out.env
                   disco="$IDP_BASE/.well-known/openid-configuration" ;;
        authentik) setup=../idp/authentik/setup.sh; out=/tmp/authentik-out.env
                   disco="$IDP_BASE/application/o/opnsense/.well-known/openid-configuration" ;;
    esac
    code=$(curl -sk -o /dev/null -w '%{http_code}' "$disco")
    if [ "$code" != 200 ]; then
        echo ">>> idp: $IDP has no provider yet (discovery answered $code), provisioning it"
        force=1
    fi
    if [ "$force" = 1 ] || [ ! -s "$out" ]; then
        if ! SP_BASE="$GUI_URL" bash "$setup" >/dev/null; then
            echo ">>> idp: WARNING could not provision $IDP; is its stack up (idp/up.sh)?"
            return 0
        fi
    fi
    if ! FORCE="$force" IDP="$IDP" SP_BASE="$GUI_URL" bash ../vagrant/register-authservers.sh >/dev/null; then
        echo ">>> idp: WARNING could not register the $IDP providers on the firewall"
        return 0
    fi
    if [ "$force" = 1 ]; then
        vagrant ssh -c "sudo sh -c 'rm -f /var/db/os-sso/saml-md/* /var/db/os-sso/oidc/*'" >/dev/null 2>&1
        echo ">>> idp: $IDP provisioned and registered with base URL $GUI_URL"
    else
        echo ">>> idp: $IDP providers present"
    fi
}

# Put the lab accounts back before every suite, so none inherits another's leftovers:
# scim.sh and the deprovisioning cases disable them on purpose, and a binding one suite
# leaves is refused by the next -- kctest, an administrator, bound by the OIDC provider
# may not be claimed by the SAML one on a username match.
reset_accounts() {
    vagrant ssh -c 'sudo php /home/vagrant/os-sso/test/vagrant/reset_sso_users.php' >/dev/null 2>&1 \
        || echo ">>> accounts: WARNING could not reset the lab accounts"
}

run_host() {
    reset_accounts
    echo "############ ${1} (host, idp=$IDP) ############"
    SSO_GUI_PORT="$PORT" SSO_GUI_URL="$GUI_URL" IDP="$IDP" IDP_BASE="$IDP_BASE" \
    IDP_USER="$IDP_USER" IDP_PASS="$IDP_PASS" IDP_MAIL="$IDP_MAIL" \
    SSO_PROVIDER="$OIDC_PROVIDER" SSO_SAML_PROVIDER="$SAML_PROVIDER" \
        bash "./$1.sh"
    case $? in
        0) ;;
        77) skipped="$skipped $1" ;;
        *) rc=1 ;;
    esac
}

run_vm() {
    reset_accounts
    echo "############ ${1} (VM) ############"
    vagrant ssh -c "sudo sh /home/vagrant/os-sso/test/e2e/$1.sh" 2>/dev/null || rc=1
}

skipped=''
sync_vm_clock
assert_idp_hosts
ensure_idp

for suite in $WANT; do
    case " $HOST_SUITES " in *" $suite "*) run_host "$suite"; continue ;; esac
    case " $VM_SUITES "   in *" $suite "*) run_vm   "$suite"; continue ;; esac
    echo "unknown suite '$suite'"; rc=1
done

echo ""
[ -z "$skipped" ] || echo "### SKIPPED:$skipped"
[ "$rc" -eq 0 ] && echo "### ALL SUITES PASSED" || echo "### SOME SUITES FAILED"
exit "$rc"
