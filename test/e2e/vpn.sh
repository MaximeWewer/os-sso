#!/bin/sh
# OpenVPN deferred web-auth test (VM-local, run as root). Drives the two halves that
# OpenVPN and the SSO callback would drive: the auth-user-pass-verify hook that defers
# the connection, and the verdict writer that releases (or denies) it.
set -u
HOOK=/usr/local/opnsense/scripts/OPNsense/SSO/auth-user-pass-verify.sh
VERDICT=/usr/local/opnsense/scripts/OPNsense/SSO/vpn_verdict.sh
STATE=/var/db/os-sso-vpn
W=/tmp/vpn-e2e
pass=0; fail=0
ok()   { echo "  PASS $1"; pass=$((pass+1)); }
ko()   { echo "  FAIL $1"; fail=$((fail+1)); }

rm -rf "$W"; mkdir -p "$W"
: > "$W/pending"; : > "$W/control"

echo ">>> case 1: a web-auth capable client is deferred"
env IV_SSO=webauth,crtext username=real.alice auth_pending_file="$W/pending" auth_control_file="$W/control" \
    untrusted_ip=203.0.113.7 sh "$HOOK" >"$W/out" 2>&1
rc=$?
[ "$rc" = "2" ] && ok "hook exits 2 (deferred)" || ko "hook exit $rc ($(cat "$W/out"))"
grep -q '^WEB_AUTH::https://' "$W/pending" && ok "pending file carries a WEB_AUTH url" \
    || ko "pending file ($(cat "$W/pending" | tr '\n' ' '))"
grep -q 'api/sso/oidc/login?provider=' "$W/pending" && ok "url points at the SSO login" \
    || ko "unexpected WEB_AUTH url"
SID=$(sed -n 's/.*&vpn=//p' "$W/pending")
[ -n "$SID" ] && ok "session id minted ($SID)" || ko "no session id in the url"
[ -f "$STATE/$SID" ] && ok "session file created under $STATE" || ko "no session file in $STATE"
# The provider the profile sent the client to, as the verdict expects it back.
PSUM=$(sed -n 5p "$STATE/$SID")
[ "${#PSUM}" = "64" ] && ok "the session file records the profile's provider" \
    || ko "line 5 of the session file is '$PSUM'"

echo ">>> case 2: the state directory is private"
MODE=$(stat -f '%Lp' "$STATE" 2>/dev/null)
[ "$MODE" = "700" ] && ok "state dir is 0700" || ko "state dir mode is $MODE"

echo ">>> case 3: a client without web-auth support is refused, not hung"
: > "$W/pending2"
env IV_SSO=crtext username=real.alice auth_pending_file="$W/pending2" auth_control_file="$W/control" \
    untrusted_ip=203.0.113.7 sh "$HOOK" >"$W/out2" 2>&1
rc=$?
[ "$rc" = "1" ] && ok "hook exits 1 (deny)" || ko "hook exit $rc"

echo ">>> case 4: a verdict from a different IP than the VPN client is denied"
"$VERDICT" "$SID" 1 198.51.100.9 >"$W/v1" 2>&1
grep -q 'ip mismatch' "$W/v1" && ok "mismatched browser IP refused ($(cat "$W/v1"))" \
    || ko "mismatch not caught ($(cat "$W/v1"))"
[ "$(cat "$W/control")" = "0" ] && ok "a deny was written to the control file" \
    || ko "control file holds '$(cat "$W/control")'"

echo ">>> case 5: the session id is single use"
"$VERDICT" "$SID" 1 203.0.113.7 '' "$PSUM" >"$W/v2" 2>&1
grep -q 'unknown vpn session' "$W/v2" && ok "consumed session id cannot be reused" \
    || ko "reuse not caught ($(cat "$W/v2"))"

echo ">>> case 6: a matching browser IP releases the tunnel"
: > "$W/pending3"; : > "$W/control3"
env IV_SSO=webauth username=real.alice auth_pending_file="$W/pending3" auth_control_file="$W/control3" \
    untrusted_ip=203.0.113.7 sh "$HOOK" >/dev/null 2>&1
SID2=$(sed -n 's/.*&vpn=//p' "$W/pending3")
"$VERDICT" "$SID2" 1 203.0.113.7 'real.alice' "$PSUM" >"$W/v3" 2>&1
case "$(cat "$W/v3")" in ok*) ok "verdict accepted" ;; *) ko "verdict said '$(cat "$W/v3")'" ;; esac
[ "$(cat "$W/control3")" = "1" ] && ok "the tunnel was authorized (control file = 1)" \
    || ko "control file holds '$(cat "$W/control3")'"

echo ">>> case 6b: a login completed at another provider is refused"
: > "$W/pending3b"; : > "$W/control3b"
env IV_SSO=webauth username=real.alice auth_pending_file="$W/pending3b" auth_control_file="$W/control3b" \
    untrusted_ip=203.0.113.7 sh "$HOOK" >/dev/null 2>&1
SID2B=$(sed -n 's/.*&vpn=//p' "$W/pending3b")
OTHER=$(printf '%s' 'some-other-provider' | sha256 -q)
"$VERDICT" "$SID2B" 1 203.0.113.7 'real.alice' "$OTHER" >"$W/v3b" 2>&1
grep -q 'provider mismatch' "$W/v3b" && ok "another provider is refused ($(cat "$W/v3b"))" \
    || ko "another provider was accepted ($(cat "$W/v3b"))"
[ "$(cat "$W/control3b")" = "0" ] && ok "a deny was written to the control file" \
    || ko "control file holds '$(cat "$W/control3b")'"

echo ">>> case 6c: an IPv6 client is bound to its address too"
: > "$W/pending3c"; : > "$W/control3c"
env IV_SSO=webauth username=real.alice auth_pending_file="$W/pending3c" auth_control_file="$W/control3c" \
    untrusted_ip6=2001:DB8::7 sh "$HOOK" >/dev/null 2>&1
SID2C=$(sed -n 's/.*&vpn=//p' "$W/pending3c")
[ "$(sed -n 2p "$STATE/$SID2C")" = "2001:db8::7" ] && ok "the IPv6 address is recorded" \
    || ko "line 2 of the session file is '$(sed -n 2p "$STATE/$SID2C")'"
"$VERDICT" "$SID2C" 1 198.51.100.9 'real.alice' "$PSUM" >"$W/v3c" 2>&1
grep -q 'ip mismatch' "$W/v3c" && ok "a browser elsewhere is refused" || ko "verdict said '$(cat "$W/v3c")'"
: > "$W/pending3d"
env IV_SSO=webauth username=real.alice auth_pending_file="$W/pending3d" auth_control_file="$W/control3c" \
    sh "$HOOK" >"$W/v3d" 2>&1
rc=$?
[ "$rc" = "1" ] && ok "no client address at all is refused" || ko "hook exit $rc ($(cat "$W/v3d"))"

echo ">>> case 7: an unknown session id is refused"
"$VERDICT" deadbeefdeadbeef 1 203.0.113.7 >"$W/v4" 2>&1
grep -q 'unknown vpn session' "$W/v4" && ok "unknown session id refused" \
    || ko "unknown id accepted ($(cat "$W/v4"))"

# OpenVPN keeps using the username the CLIENT sent -- it never asks again on a deferred
# path -- so that name, not the authenticated one, drives username-as-common-name, a
# client-config-dir and per-user rules. The state file records both so a mismatch is
# visible, and refuses it when the operator asked.
defer() { # $1 = claimed username, $2 = pending file -> echoes the session id
    : > "$2"
    env IV_SSO=webauth username="$1" auth_pending_file="$2" auth_control_file="$3" \
        untrusted_ip=203.0.113.7 sh "$HOOK" >/dev/null 2>&1
    sed -n 's/.*&vpn=//p' "$2"
}

echo ">>> case 8: the claimed username is recorded alongside the control path"
SID3=$(defer 'claimed.bob' "$W/pending4" "$W/control4")
[ "$(sed -n 3p "$STATE/$SID3")" = "claimed.bob" ] \
    && ok "the client-supplied username is stored" \
    || ko "line 3 of the session file is '$(sed -n 3p "$STATE/$SID3")'"

# The verdict script sources vpn.conf AFTER the environment, so the file is what
# decides -- which is right in production, and means the setting has to be flipped there
# to test it. The generated file is restored from the model at the end of the suite.
CONF=/usr/local/etc/sso/vpn.conf
set_enforce() {
    # Per profile now: the verdict script resolves the flag of the profile that
    # deferred the attempt, which is the one the hook recorded in the session file.
    P=$(sed -n "s/^DEFAULT_PROFILE='\(.*\)'$/\1/p" "$CONF")
    sed -i '' "/^PROFILE_${P}_ENFORCE_USERNAME=/d" "$CONF" 2>/dev/null
    printf "PROFILE_%s_ENFORCE_USERNAME='%s'\n" "$P" "$1" >> "$CONF"
}

echo ">>> case 9: a mismatch is allowed but logged while enforcement is off"
set_enforce 0
: > "$W/control4"
"$VERDICT" "$SID3" 1 203.0.113.7 'real.alice' "$PSUM" >"$W/v5" 2>&1
case "$(cat "$W/v5")" in ok*) ok "a differing username is accepted when not enforced" ;; \
    *) ko "verdict said '$(cat "$W/v5")'" ;; esac
[ "$(cat "$W/control4")" = "1" ] && ok "and the tunnel was authorized" \
    || ko "control file holds '$(cat "$W/control4")'"

echo ">>> case 10: with enforcement on, a mismatch is refused"
SID4=$(defer 'claimed.bob' "$W/pending5" "$W/control5")
: > "$W/control5"
set_enforce 1
"$VERDICT" "$SID4" 1 203.0.113.7 'real.alice' "$PSUM" >"$W/v6" 2>&1
grep -q 'username mismatch' "$W/v6" && ok "the mismatch is refused ($(cat "$W/v6"))" \
    || ko "mismatch not caught ($(cat "$W/v6"))"
[ "$(cat "$W/control5")" = "0" ] && ok "a deny was written to the control file" \
    || ko "control file holds '$(cat "$W/control5")'"

echo ">>> case 11: with enforcement on, a matching username passes"
SID5=$(defer 'real.alice' "$W/pending6" "$W/control6")
: > "$W/control6"
"$VERDICT" "$SID5" 1 203.0.113.7 'real.alice' "$PSUM" >"$W/v7" 2>&1
case "$(cat "$W/v7")" in ok*) ok "a matching username is accepted" ;; \
    *) ko "verdict said '$(cat "$W/v7")'" ;; esac
[ "$(cat "$W/control6")" = "1" ] && ok "and the tunnel was authorized" \
    || ko "control file holds '$(cat "$W/control6")'"

echo ">>> case 12: enforcement refuses a client that sent no username"
: > "$W/pending7"; : > "$W/control7"
env IV_SSO=webauth username='' auth_pending_file="$W/pending7" auth_control_file="$W/control7" \
    untrusted_ip=203.0.113.7 sh "$HOOK" >"$W/v8" 2>&1
rc=$?
[ "$rc" = "1" ] && ok "the hook refuses an empty username before browser login" \
    || ko "empty username returned $rc ($(cat "$W/v8"))"
grep -q 'sent no username' "$W/v8" && ok "the refusal explains the missing username" \
    || ko "missing username was not explained ($(cat "$W/v8"))"

echo ">>> case 12b: compatibility mode returns the tunnel's common name"
set_enforce 0   # case 10 left enforcement on, and this case is about the echo
SID7=$(defer 'claimed.carol' "$W/pending9" "$W/control9")
: > "$W/control9"
"$VERDICT" "$SID7" 1 203.0.113.7 'real.alice' "$PSUM" >"$W/v9" 2>&1
# It is what SessionRegistry records so a later revocation can kill the tunnel: OpenVPN
# knows the client by the name it sent, not by the account that signed in.
[ "$(cat "$W/v9")" = "ok claimed.carol" ] && ok "the common name comes back with the verdict" \
    || ko "verdict said '$(cat "$W/v9")'"

echo ">>> case 13: abandoned session files are swept"
STALE="$STATE/staleaaaabbbbccccddddeeeeffff0000"
printf '/tmp/x\n203.0.113.7\nold\n' > "$STALE"
touch -t 202001010000 "$STALE"
defer 'sweep.probe' "$W/pending8" "$W/control8" >/dev/null
[ ! -f "$STALE" ] && ok "a session file older than the web-auth timeout is removed" \
    || ko "the stale session file survived"

echo ">>> case 14: a name with an accent stays that name"
set_enforce 1
SID9=$(defer 'Zoé Müller, IT' "$W/pending10" "$W/control10")
: > "$W/control10"
"$VERDICT" "$SID9" 1 203.0.113.7 'Zoé Müller, IT' "$PSUM" >"$W/v10" 2>&1
[ "$(cat "$W/v10")" = "ok Zoé Müller, IT" ] && ok "the username rule and the verdict see it whole" \
    || ko "verdict said '$(cat "$W/v10")'"

echo ">>> case 14b: strict User/CN matching binds the certificate to the account"
set_enforce 0
P=$(sed -n "s/^DEFAULT_PROFILE='\(.*\)'$/\1/p" "$CONF")
strict() { # <1|2> <certificate CN> <username sent> <account that signs in>: the verdict, or the hook's refusal
    : > "$W/pending11"; : > "$W/control11"
    env IV_SSO=webauth username="$3" common_name="$2" auth_pending_file="$W/pending11" \
        auth_control_file="$W/control11" untrusted_ip=203.0.113.7 sh "$HOOK" "$P" "strict-cn=$1" /creds 2>&1
    [ $? = 2 ] || return 0
    "$VERDICT" "$(sed -n 's/.*&vpn=//p' "$W/pending11")" 1 203.0.113.7 "$4" "$PSUM" 2>&1
}
is() { case "$2" in $1) ok "$3" ;; *) ko "$3: '$2'" ;; esac; }
is 'ok*' "$(strict 1 real.alice real.alice real.alice)" "one's own certificate passes"
is 'certificate mismatch' "$(strict 1 real.alice '' real.bob)" "another account's certificate is refused"
[ "$(cat "$W/control11")" = "0" ] && ok "with a deny in the control file" || ko "control file holds '$(cat "$W/control11")'"
is 'certificate mismatch' "$(strict 1 real.alice real.alice real.bob)" "even under the certificate's username"
is '*does not match certificate*' "$(strict 1 real.alice real.bob real.bob)" "a username other than the certificate's never reaches the browser"
is '*no certificate name*' "$(strict 1 '' real.bob real.bob)" "no certificate at all is refused"
is 'certificate mismatch' "$(strict 1 Real.Alice '' real.alice)" "case counts"
is 'ok*' "$(strict 2 Real.Alice real.alice real.alice)" "unless the instance ignores it"
is '*invalid argument*' "$(strict 3 real.alice real.alice real.alice)" "an unknown value is refused"
set_enforce 1

echo ">>> case 15: a revocation drops a real tunnel, whatever its name"
# An OpenVPN of its own, with a management socket where core puts the instances' ones and
# a login anything passes: what is under test is only the kill, through configd.
PKI=/usr/local/etc/sso/pki
KSOCK=/var/etc/openvpn/lab-kill.sock
if [ ! -r "$PKI/server.crt" ]; then
    echo "  SKIP no lab PKI (run vagrant/setup-vpn-server.sh)"
else
    mkdir -p /var/etc/openvpn; rm -f "$KSOCK"
    openvpn --daemon --writepid "$W/ks.pid" --log "$W/ks.log" --dev tun --proto udp --local 127.0.0.1 \
        --port 11940 --ca "$PKI/ca.crt" --cert "$PKI/server.crt" --key "$PKI/server.key" --dh none \
        --topology subnet --server 10.98.0.0 255.255.255.0 --verify-client-cert none \
        --username-as-common-name --script-security 2 --auth-user-pass-verify /usr/bin/true via-file \
        --tmp-dir "$W" --duplicate-cn --management "$KSOCK" unix
    for _ in $(seq 1 25); do [ -S "$KSOCK" ] && break; sleep 0.2; done
    tunnel() { # <name>: connect a client under that name, 0 once it is up
        printf '%s\nx\n' "$1" > "$W/kc.creds"; : > "$W/kc.log"
        openvpn --daemon --writepid "$W/kc.pid" --log "$W/kc.log" --client --dev null --proto udp \
            --remote 127.0.0.1 11940 --nobind --ca "$PKI/ca.crt" --remote-cert-tls server \
            --auth-user-pass "$W/kc.creds" --connect-retry-max 1
        for _ in $(seq 1 50); do
            grep -q 'Initialization Sequence Completed' "$W/kc.log" && return 0
            sleep 0.2
        done
        return 1
    }
    for name in 'plain.name' 'Zoé Müller, IT' "O'Brien" 'say "hi" \ there' '#1 user'; do
        if ! tunnel "$name"; then
            ko "no tunnel for '$name' ($(tail -1 "$W/kc.log"))"
        else
            OUT=$(php -r 'require "/usr/local/opnsense/mvc/script/load_phalcon.php";
                echo (new OPNsense\Core\Backend())->configdpRun("sso vpn_kill", [$argv[1]]);' -- "$name")
            case "$OUT" in *'"killed": 1'*) ok "killed '$name'" ;; *) ko "'$name' was not killed ($OUT)" ;; esac
        fi
        [ -f "$W/kc.pid" ] && kill "$(cat "$W/kc.pid")" 2>/dev/null
        rm -f "$W/kc.pid"
    done
    case "$(/usr/local/opnsense/scripts/OPNsense/SSO/vpn_kill.py 127.0.0.1:11940)" in
        *'invalid common name'*) ok "an address is not a name" ;; *) ko "an address was accepted" ;; esac
    kill "$(cat "$W/ks.pid")" 2>/dev/null; rm -f "$KSOCK"
fi

# Put the generated file back the way the model says.
configctl template reload OPNsense/SSO >/dev/null 2>&1

echo ""
echo ">>> RESULT: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
