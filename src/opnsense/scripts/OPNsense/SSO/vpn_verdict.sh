#!/bin/sh
# os-sso: write an OpenVPN deferred-auth verdict (root, via configd).
#   vpn_verdict.sh <sid> <0|1> <browser_ip> [<authenticated_username> [<provider_sha256>]]
# The auth-user-pass-verify script stored {sid -> control_file, client_ip,
# claimed_username}. We resolve and consume that mapping (single use), require the
# browser that completed the SSO login to share the VPN client's source IP, then
# write the verdict OpenVPN waits for.
set -eu

SID=$(printf '%s' "${1:-}" | tr -cd 'a-f0-9')
VERDICT=$(printf '%s' "${2:-0}" | tr -cd '01')
BROWSER_IP=$(printf '%s' "${3:-}" | tr -cd '0-9a-fA-F.:' | tr 'A-F' 'a-f' | sed 's/^::ffff://')
# The account that actually signed in at the IdP.
AUTH_USER=$(printf '%s' "${4:-}" | LC_ALL=C tr -cd '\40-\176\200-\377')
# SHA-256 of the provider the login was completed at.
AUTH_PROVIDER=$(printf '%s' "${5:-}" | tr -cd 'a-f0-9')
[ -n "$VERDICT" ] || VERDICT=0

# Same file the hook reads, for ENFORCE_USERNAME. Which profile's, though, is only
# known once the session mapping below has been read -- so the lookup happens there.
CONF=/usr/local/etc/sso/vpn.conf
[ -r "$CONF" ] && . "$CONF"

# Root-owned tree (/var/db is 0755 root:wheel), not the world-writable /var/tmp:
# the session map decides which control file we write a positive verdict into.
DIR=/var/db/os-sso-vpn
MAP="$DIR/$SID"

if [ -z "$SID" ]; then
    echo "unknown vpn session"
    exit 1
fi

# Atomically claim the mapping: the rename is the single-use gate, so two
# concurrent verdicts for one sid cannot both read it (the loser's mv fails).
# mv on a missing source also fails, covering the unknown-session case.
WORK="$MAP.$$"
if ! mv "$MAP" "$WORK" 2>/dev/null; then
    echo "unknown vpn session"
    exit 1
fi

CONTROL=$(sed -n 1p "$WORK")
CLIENT_IP=$(sed -n 2p "$WORK")
CLAIMED_USER=$(sed -n 3p "$WORK")   # empty for a session started before the upgrade
PROFILE=$(sed -n 4p "$WORK")        # likewise
PROVIDER_SUM=$(sed -n 5p "$WORK" | tr -cd 'a-f0-9')   # likewise
CERT_CN=$(sed -n 6p "$WORK" | LC_ALL=C tr -cd '\40-\176\200-\377')   # likewise
STRICT_CN=$(sed -n 7p "$WORK" | tr -cd '0-2')   # likewise
rm -f "$WORK"   # single use

# The username rule belongs to the profile that deferred this attempt. A session file
# written before profiles existed names none, and then there is nothing to look up.
case "$PROFILE" in
    ''|*[!A-Za-z0-9_]*) ENFORCE_USERNAME=0 ;;
    *) eval "ENFORCE_USERNAME=\"\${PROFILE_${PROFILE}_ENFORCE_USERNAME:-1}\"" ;;
esac

case "$CONTROL" in
    /*) ;;
    *) echo "invalid control path"; exit 1 ;;
esac

# IP binding: if the client IP was captured, the browser completing the login must
# match it. Mismatch -> deny the tunnel (write 0) and fail.
# A session file always carries the client's address now (the hook refuses to defer
# without one); an empty one is a file from before that, or not the hook's.
if [ -z "$CLIENT_IP" ] || [ "$CLIENT_IP" != "$BROWSER_IP" ]; then
    printf '0' > "$CONTROL"
    echo "client/browser ip mismatch"
    exit 1
fi

# OpenVPN keeps using the username the client sent -- it never asks again on a
# deferred path -- so the name that drives username-as-common-name, client-config-dir
# and per-user rules is whatever the client asked for, while the browser login only
# decided WHETHER the tunnel comes up. The two names land in two different logs and
# nothing joins them, so log both here, and refuse the mismatch when the operator
# turned that on. Enforcement also requires both names to be present: an empty client
# username is not a safe identity for username-as-common-name, a client-config-dir or
# per-user rules, and an empty authenticated username must never approve anything.
# The login has to be completed at the provider the profile sent the client to: the
# WEB_AUTH url's provider= is the client's to change. A session file written before
# the hook recorded it has nothing to compare, and is gone within the web-auth timeout.
# A refusal (the device flow's, when the user said no or never answered) needs none of
# the checks below, which only stand between a login and a tunnel: write it and stop.
if [ "$VERDICT" = "0" ]; then
    printf '0' > "$CONTROL"
    echo "denied"
    exit 0
fi

if [ -n "$PROVIDER_SUM" ] && [ "$PROVIDER_SUM" != "$AUTH_PROVIDER" ]; then
    printf '0' > "$CONTROL"
    logger -t os-sso -p auth.warning \
        "vpn: refused a login completed at another provider than the profile's ('$AUTH_USER')"
    echo "provider mismatch"
    exit 1
fi

if [ "$ENFORCE_USERNAME" = "1" ] && \
    { [ -z "$CLAIMED_USER" ] || [ -z "$AUTH_USER" ] || [ "$CLAIMED_USER" != "$AUTH_USER" ]; }; then
    printf '0' > "$CONTROL"
    logger -t os-sso -p auth.warning \
        "vpn: refused username binding, client='$CLAIMED_USER' authenticated='$AUTH_USER'"
    echo "username mismatch"
    exit 1
fi
# "Strict User/CN Matching" on the instance: the certificate has to be the account's.
if [ "${STRICT_CN:-0}" != "0" ]; then
    WANT=$CERT_CN; GOT=$AUTH_USER
    if [ "$STRICT_CN" = "2" ]; then
        WANT=$(printf '%s' "$WANT" | LC_ALL=C tr 'A-Z' 'a-z')
        GOT=$(printf '%s' "$GOT" | LC_ALL=C tr 'A-Z' 'a-z')
    fi
    if [ -z "$GOT" ] || [ "$WANT" != "$GOT" ]; then
        printf '0' > "$CONTROL"
        logger -t os-sso -p auth.warning \
            "vpn: refused certificate of '$CERT_CN' for '$AUTH_USER' (strict User/CN matching)"
        echo "certificate mismatch"
        exit 1
    fi
fi
if [ -n "$CLAIMED_USER" ] && [ "$CLAIMED_USER" != "$AUTH_USER" ]; then
    logger -t os-sso -p auth.notice \
        "vpn: client asked for '$CLAIMED_USER', '$AUTH_USER' signed in (not enforced)"
fi

printf '%s' "$VERDICT" > "$CONTROL"
# Echo the common name the tunnel will carry back to the caller: OpenVPN keeps using the
# name the client sent, so it is the only handle a later revocation can kill it with.
if [ -n "$CLAIMED_USER" ]; then
    echo "ok $CLAIMED_USER"
else
    echo "ok"
fi
# Without username-as-common-name the tunnel goes by its certificate's name instead:
# hand that back too, on its own line, so a revocation can kill it either way.
if [ -n "$CERT_CN" ] && [ "$CERT_CN" != "$CLAIMED_USER" ]; then
    echo "$CERT_CN"
fi
