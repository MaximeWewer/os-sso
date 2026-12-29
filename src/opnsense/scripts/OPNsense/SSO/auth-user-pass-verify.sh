#!/bin/sh
# os-sso OpenVPN deferred web authentication (WEB_AUTH / pending-auth).
#
# Wire into an OpenVPN server with:
#   auth-user-pass-verify /usr/local/opnsense/scripts/OPNsense/SSO/auth-user-pass-verify.sh via-file
#
# Lives here, not under service/templates: a configd "template reload" rewrites its
# targets with default permissions, which would strip this script's execute bit and
# break every VPN login. Only the generated vpn.conf is a template.
#
# OpenVPN 2.5+ exports for a deferred auth attempt:
#   $username, $auth_pending_file, $auth_control_file, and peer-info $IV_SSO.
# We hand the client a WEB_AUTH url to our OIDC login and defer (exit 2). The
# os-sso OIDC callback writes the final verdict (1/0) into $auth_control_file.
set -eu
# Create the state dir/files private from the start (the session file holds the
# auth-control path + client IP); the explicit chmods below are belt-and-suspenders.
umask 077

CONF=/usr/local/etc/sso/vpn.conf
[ -r "$CONF" ] && . "$CONF"

# Which profile this OpenVPN server uses. It is our first argument -- OpenVPN appends
# the credentials file after whatever the auth-user-pass-verify line carries, so an
# argument that looks like a path is that file and not a profile name. A server that
# names none gets the first enabled profile, which keeps every configuration written
# before profiles existed working untouched.
PROFILE="${1:-}"
case "$PROFILE" in
    /*|'') PROFILE="${DEFAULT_PROFILE:-}" ;;
    *[!A-Za-z0-9_]*)
        echo "os-sso vpn: invalid profile name '$PROFILE'" >&2
        exit 1
        ;;
esac
if [ -z "$PROFILE" ]; then
    echo "os-sso vpn: no enabled web-auth profile in $CONF" >&2
    exit 1
fi

# The instance's "Strict User/CN Matching": 1, or 2 to ignore case. Core enforces it in
# the verifier this script replaces, so it is ours to enforce.
STRICT_CN=0
case "${2:-}" in
    strict-cn=1) STRICT_CN=1 ;;
    strict-cn=2) STRICT_CN=2 ;;
    strict-cn=*) echo "os-sso vpn: invalid argument '$2' (strict-cn=1|2)" >&2; exit 1 ;;
esac

# Resolve PROFILE_<name>_* into the plain names the rest of the script uses. eval
# rather than ${!var}: this is /bin/sh, and the name has already been reduced to
# letters, digits and underscores above.
for field in PROTOCOL PROVIDER PROVIDER_ENC HOST TIMEOUT ENFORCE_USERNAME DEVICE_FLOW; do
    eval "$field=\"\${PROFILE_${PROFILE}_${field}:-}\""
done
PROTOCOL="${PROTOCOL:-oidc}"   # oidc | saml
# Percent-encoded form for the query string. Falls back to the raw name so a
# vpn.conf written by an older build still works (rewritten on the next save).
PROVIDER_ENC="${PROVIDER_ENC:-$PROVIDER}"
TIMEOUT="${TIMEOUT:-180}"
ENFORCE_USERNAME="${ENFORCE_USERNAME:-1}"
# Root-owned tree, not the world-writable /var/tmp: the per-session file holds the
# auth-control path a positive verdict gets written to.
STATE_DIR=/var/db/os-sso-vpn

case "$PROTOCOL" in
    oidc|saml) ;;
    *) echo "os-sso vpn: invalid PROTOCOL '$PROTOCOL' (oidc|saml)" >&2; exit 1 ;;
esac

# The GUI keeps this between 30 and 900, but the file can be hand-edited and we do
# arithmetic on it below.
case "$TIMEOUT" in
    ''|*[!0-9]*) echo "os-sso vpn: invalid TIMEOUT '$TIMEOUT' (seconds)" >&2; exit 1 ;;
esac

if [ -z "$PROVIDER" ] || [ -z "$HOST" ]; then
    echo "os-sso vpn: profile '$PROFILE' has no provider/host in $CONF" >&2
    exit 1
fi

case "$ENFORCE_USERNAME" in
    0|1) ;;
    *) echo "os-sso vpn: invalid ENFORCE_USERNAME '$ENFORCE_USERNAME' (0|1)" >&2; exit 1 ;;
esac

# Capture the client-supplied name before sending anyone through the browser. With
# identity binding enabled, an empty name can never become a safe OpenVPN common name,
# and discovering that only after MFA wastes the login and obscures the real error.
# Printable ASCII and every byte above it: a name with an accent has to stay that name, or
# neither the username rule nor a later revocation would recognise it.
CLAIMED_USER=$(printf '%s' "${username:-}" | LC_ALL=C tr -cd '\40-\176\200-\377')
if [ "$ENFORCE_USERNAME" = "1" ] && [ -z "$CLAIMED_USER" ]; then
    echo "os-sso vpn: username binding is enabled but the client sent no username" >&2
    exit 1
fi

# Here on the name the client asked for, before anyone is sent through a browser; the
# verdict checks the account that signs in, which is the one that counts.
CERT_CN=$(printf '%s' "${common_name:-}" | LC_ALL=C tr -cd '\40-\176\200-\377')
fold() {
    if [ "$STRICT_CN" = "2" ]; then printf '%s' "$1" | LC_ALL=C tr 'A-Z' 'a-z'; else printf '%s' "$1"; fi
}
if [ "$STRICT_CN" != "0" ]; then
    if [ -z "$CERT_CN" ]; then
        echo "os-sso vpn: strict User/CN matching is on but the client has no certificate name" >&2
        exit 1
    fi
    if [ -n "$CLAIMED_USER" ] && [ "$(fold "$CLAIMED_USER")" != "$(fold "$CERT_CN")" ]; then
        echo "os-sso vpn: username '$CLAIMED_USER' does not match certificate '$CERT_CN'" >&2
        exit 1
    fi
fi

# The client must advertise web-auth SSO capability, else there is no browser to
# drive -- deny rather than hang. A client that can only show a text challenge
# (crtext: a headless OpenVPN 2.6 with "setenv IV_SSO crtext") gets the device flow
# instead, when the profile offers it: a code to enter at the IdP on any other device.
METHOD=webauth
case "${IV_SSO:-}" in
    *webauth*) ;;
    *crtext*)
        if [ "${DEVICE_FLOW:-0}" = "1" ] && [ "$PROTOCOL" = "oidc" ]; then
            METHOD=device
        else
            echo "os-sso vpn: client has no webauth capability and the profile offers no device flow (IV_SSO=${IV_SSO})" >&2
            exit 1
        fi
        ;;
    *) echo "os-sso vpn: client has no webauth capability (IV_SSO=${IV_SSO:-none})" >&2; exit 1 ;;
esac

# Deferred auth requires the pending/control files (OpenVPN 2.5+).
if [ -z "${auth_pending_file:-}" ] || [ -z "${auth_control_file:-}" ]; then
    echo "os-sso vpn: no deferred-auth support from OpenVPN" >&2
    exit 1
fi

# SHA-256 of a string, hex: sha256(1) on FreeBSD, sha256sum elsewhere.
sha256_of() {
    if command -v sha256 >/dev/null 2>&1; then
        printf '%s' "$1" | sha256 -q
    else
        printf '%s' "$1" | sha256sum | cut -d' ' -f1
    fi
}

mkdir -p "$STATE_DIR"
# Fail closed: a state dir we cannot lock down (e.g. pre-existing world-readable, or
# a symlink someone planted) must not hold the per-session control-file path + client
# IP -- that file is what a later verdict trusts to pick the file it writes 1 into.
[ ! -h "$STATE_DIR" ] || { echo "os-sso vpn: $STATE_DIR is a symlink" >&2; exit 1; }
chmod 700 "$STATE_DIR" || { echo "os-sso vpn: cannot secure $STATE_DIR" >&2; exit 1; }

# Sweep abandoned attempts. A session file is only consumed by a verdict, so every
# login the user walked away from used to stay here for good -- this is the one store
# in the plugin with no expiry of its own. Anything older than the web-auth timeout
# can no longer be completed: OpenVPN has long dropped the handshake it belonged to.
# Also collects any ".$$" work file a verdict left behind if it was killed mid-write.
# The directory is shared by every profile, so the age is the longest timeout any of
# them may have (the GUI caps it at 900s), not this profile's: a 60s profile must not
# sweep away a login still pending on a 900s one.
SWEEP_AFTER=900
[ "$TIMEOUT" -le "$SWEEP_AFTER" ] || SWEEP_AFTER=$TIMEOUT
find "$STATE_DIR" -type f -mmin "+$((SWEEP_AFTER / 60 + 2))" -delete 2>/dev/null || true

# One-time, unguessable session id mapped to this attempt's control file, the
# client's source IP and the username it asked for. The web callback resolves +
# consumes it (single use); the verdict is only written if the browser completing
# the SSO login comes from the same IP as the VPN client (binds the deferred
# approval to the connecting peer).
SID=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
# IPv4 or IPv6, whichever the client connected over -- OpenVPN sets *_ip6 instead of
# *_ip for an IPv6 peer, and an empty address would let the verdict skip the check.
# An IPv4 peer on a dual-stack socket can arrive IPv4-mapped (::ffff:a.b.c.d).
CLIENT_IP="${untrusted_ip:-${trusted_ip:-${untrusted_ip6:-${trusted_ip6:-}}}}"
CLIENT_IP=$(printf '%s' "$CLIENT_IP" | tr 'A-F' 'a-f' | sed 's/^::ffff://')
if [ -z "$CLIENT_IP" ]; then
    echo "os-sso vpn: OpenVPN gave no client address to bind the browser login to" >&2
    exit 1
fi
# Whatever the client typed at the prompt -- untrusted, and OpenVPN never revisits
# it on a deferred path, so vpn_verdict.sh logs it next to the account that really
# authenticated and can refuse a mismatch when the operator asked it to. Reduced to
# printable ASCII on one line: it is about to become a line in a state file.
{
    printf '%s\n' "$auth_control_file"
    printf '%s\n' "$CLIENT_IP"
    printf '%s\n' "$CLAIMED_USER"
    # Which profile deferred this attempt: the verdict script needs it to read the
    # right ENFORCE_USERNAME back out of vpn.conf.
    printf '%s\n' "$PROFILE"
    # And which provider it sent the client to, as a SHA-256 so no provider name has
    # to survive configd's argument handling: the verdict refuses a login completed at
    # any other one. The WEB_AUTH url is in the client's hands, and its provider=
    # parameter is easily changed to a provider this profile does not use.
    printf '%s\n' "$(sha256_of "$PROVIDER")"
    # And the certificate's common name. Without username-as-common-name it is the name
    # OpenVPN knows the tunnel by, so a revocation has to be able to kill it by it.
    printf '%s\n' "$CERT_CN"
    printf '%s\n' "$STRICT_CN"
} > "$STATE_DIR/$SID"
chmod 600 "$STATE_DIR/$SID" || { rm -f "$STATE_DIR/$SID"; echo "os-sso vpn: cannot secure session file" >&2; exit 1; }

if [ "$METHOD" = "device" ]; then
    # Ask the IdP for a device code, show it through the client's challenge text, and
    # leave a detached poller to write the verdict once the user has answered at the
    # IdP. The text asks for no response (no R flag): approving at the IdP is the answer.
    FLOW=/usr/local/opnsense/scripts/OPNsense/SSO/device_flow.php
    # OpenVPN serves nobody while this runs: start gives the IdP 3 seconds, and timeout(1)
    # is there for whatever that does not cover.
    if ! CHALLENGE=$(timeout 6 /usr/local/bin/php "$FLOW" start "$SID" "$PROVIDER" "$TIMEOUT"); then
        rm -f "$STATE_DIR/$SID"
        echo "os-sso vpn: could not start a device authorization at '$PROVIDER'" >&2
        exit 1
    fi
    /usr/sbin/daemon -f /usr/local/bin/php "$FLOW" poll "$SID"
    {
        printf '%s\n' "$TIMEOUT"
        printf 'crtext\n'
        printf 'CR_TEXT:E:%s\n' "$CHALLENGE"
    } > "$auth_pending_file"
    exit 2
fi

# Defer and point the client at the browser SSO login.
{
    printf '%s\n' "$TIMEOUT"
    printf 'webauth\n'
    printf 'WEB_AUTH::https://%s/api/sso/%s/login?provider=%s&vpn=%s\n' \
        "$HOST" "$PROTOCOL" "$PROVIDER_ENC" "$SID"
} > "$auth_pending_file"

exit 2   # 2 = authentication deferred
