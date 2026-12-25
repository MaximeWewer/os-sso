#!/bin/sh
# JWT forward-auth end-to-end test, fully local in the VM (the source gate is
# REMOTE_ADDR, which for a localhost curl is 127.0.0.1). Run as root in the VM.
set -e
H=/home/vagrant/os-sso/test/vagrant
W=/tmp/jwt-e2e
GUI=https://127.0.0.1
HDR='X-Auth-Request-Jwt'
pass=0; fail=0
mkdir -p "$W"

# Clean any SSO test users left by a previous run: os-sso now refuses to re-bind
# the username claim to a pre-existing privileged/password account, so a stale
# jwtuser/grpprobe would otherwise make the binding + group cases non-reproducible.
echo ">>> resetting SSO test users for a reproducible run"
php "$H/reset_sso_users.php" >/dev/null || true

echo ">>> generating RSA keypair"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$W/priv.pem" 2>/dev/null
openssl rsa -in "$W/priv.pem" -pubout -out "$W/pub.pem" 2>/dev/null

code() { # method url [header]  -> prints http_code
    if [ -n "$3" ]; then
        curl -ks -o /dev/null -w '%{http_code}' -H "$3" "$2"
    else
        curl -ks -o /dev/null -w '%{http_code}' "$2"
    fi
}
check() { # label expected actual
    if [ "$2" = "$3" ]; then echo "  PASS $1 ($3)"; pass=$((pass+1));
    else echo "  FAIL $1 (expected $2, got $3)"; fail=$((fail+1)); fi
}

# --- positive: trusted source + valid token -----------------------------------
echo ">>> case 1: valid token from trusted 127.0.0.1"
JWT_TRUSTED='127.0.0.1' JWT_PUBKEY="$(cat "$W/pub.pem")" php "$H/add_jwt_authserver.php" >/dev/null
TOKEN=$(PRIV="$W/priv.pem" php "$H/sign_jwt.php")
c=$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $TOKEN")
check "valid token -> 302 redirect" 302 "$c"
if php "$H/dump_user.php" jwtuser 2>/dev/null | grep -q 'uid='; then
    echo "  PASS user 'jwtuser' provisioned in config.xml"; pass=$((pass+1))
else
    echo "  FAIL user 'jwtuser' not provisioned"; fail=$((fail+1)); fi

# --- session works: reuse the cookie on an authenticated page -----------------
echo ">>> case 2: established session reaches an authenticated page"
curl -ks -c "$W/jar" -o /dev/null -H "$HDR: $TOKEN" "$GUI/api/sso/jwt/login?provider=jwttest"
# /api/core/menu/search needs a session; 200 = authenticated, 40x = not.
c=$(curl -ks -b "$W/jar" -o /dev/null -w '%{http_code}' "$GUI/api/core/menu/search")
check "session cookie authenticated" 200 "$c"

# --- a signed-in user's login link ---------------------------------------------
echo ">>> case 2b: a signed-in user's login link lands on the GUI (SignedInLogin)"
signedin() { curl -ks -b "$W/jar" -o /dev/null -w '%{http_code} %{redirect_url}' "$@"; }
R=$(signedin -H 'Sec-Fetch-Dest: document' "$GUI/api/sso/jwt/login?provider=jwttest&url=/ui/diagnostics/log/core/system")
check "a navigation lands on the requested page" "302 $GUI/ui/diagnostics/log/core/system" "$R"
R=$(signedin -H 'Sec-Fetch-Dest: document' "$GUI/api/sso/jwt/login?provider=jwttest&url=//evil.example")
case "$R" in
    "302 $GUI"/*) echo "  PASS an off-site url is not followed ($R)"; pass=$((pass+1)) ;;
    *) echo "  FAIL an off-site url (got: $R)"; fail=$((fail+1)) ;;
esac
check "a subresource is still refused" 400 \
    "$(signedin -H 'Sec-Fetch-Dest: image' "$GUI/api/sso/jwt/login?provider=jwttest" | cut -d' ' -f1)"
check "and the session is untouched" 200 \
    "$(curl -ks -b "$W/jar" -o /dev/null -w '%{http_code}' "$GUI/api/core/menu/search")"

# --- negative: untrusted source ----------------------------------------------
echo ">>> case 3: same token but source not in trusted list -> rejected"
JWT_TRUSTED='10.99.0.0/16' JWT_PUBKEY="$(cat "$W/pub.pem")" php "$H/add_jwt_authserver.php" >/dev/null
c=$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $TOKEN")
check "untrusted source -> 400" 400 "$c"

# --- negative: tampered token (signature) ------------------------------------
echo ">>> case 4: tampered token -> rejected"
JWT_TRUSTED='127.0.0.1' JWT_PUBKEY="$(cat "$W/pub.pem")" php "$H/add_jwt_authserver.php" >/dev/null
BAD="${TOKEN}x"
c=$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $BAD")
check "bad signature -> 400" 400 "$c"

# --- negative: wrong audience -------------------------------------------------
echo ">>> case 5: token with wrong aud -> rejected"
WRONGAUD=$(PRIV="$W/priv.pem" JWT_AUD='someone-else' php "$H/sign_jwt.php")
c=$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $WRONGAUD")
check "wrong aud -> 400" 400 "$c"

# --- negative: no header ------------------------------------------------------
echo ">>> case 6: no token header -> rejected"
c=$(code GET "$GUI/api/sso/jwt/login?provider=jwttest")
check "missing header -> 400" 400 "$c"

# --- group mapping: an unmapped IdP "admins" must NOT escalate -----------
# Register with no default groups + no map; the token carries groups=["admins"],
# which the 1:1 fallback must refuse (privileged). User is provisioned all the
# same, but without admins. grpprobe keeps jwtuser's case 1 result untouched.
echo ">>> case 7: unmapped IdP group 'admins' is refused (privileged 1:1)"
JWT_TRUSTED='127.0.0.1' JWT_GROUPS='' JWT_PUBKEY="$(cat "$W/pub.pem")" php "$H/add_jwt_authserver.php" >/dev/null
# Distinct sub: the durable subject match would otherwise return case 1's jwtuser
# (sign_jwt defaults sub to a shared value), so grpprobe would never be created.
GTOKEN=$(PRIV="$W/priv.pem" JWT_USER='grpprobe' JWT_SUB='grpprobe-sub' php "$H/sign_jwt.php")
gc=$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $GTOKEN")
g=$(php "$H/dump_user.php" grpprobe 2>/dev/null || true)
if [ "$gc" = "302" ] && echo "$g" | grep -q 'uid=' && ! echo "$g" | grep -qw 'admins'; then
    echo "  PASS unmapped IdP 'admins' not granted (login=$gc $g)"; pass=$((pass+1))
else
    echo "  FAIL unmapped IdP 'admins' (login=$gc $g)"; fail=$((fail+1)); fi

# --- group mapping: an explicit operator map DOES grant admins -----------
echo ">>> case 8: explicit group map 'admins:admins' grants admins"
JWT_TRUSTED='127.0.0.1' JWT_GROUPS='' JWT_GROUP_MAP='admins:admins' JWT_PUBKEY="$(cat "$W/pub.pem")" php "$H/add_jwt_authserver.php" >/dev/null
gc=$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $GTOKEN")
g=$(php "$H/dump_user.php" grpprobe 2>/dev/null || true)
if [ "$gc" = "302" ] && echo "$g" | grep -qw 'admins'; then
    echo "  PASS explicit map granted admins (login=$gc $g)"; pass=$((pass+1))
else
    echo "  FAIL explicit map did not grant admins (login=$gc $g)"; fail=$((fail+1)); fi

# --- replay / freshness guards -------------------------------------------------
echo ">>> case 9: a token with no iat is refused"
JWT_TRUSTED='127.0.0.1' JWT_PUBKEY="$(cat "$W/pub.pem")" php "$H/add_jwt_authserver.php" >/dev/null
NOIAT=$(PRIV="$W/priv.pem" JWT_NO_IAT=1 php "$H/sign_jwt.php")
check "token without iat -> 400" 400 "$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $NOIAT")"

echo ">>> case 10: maximum token age"
JWT_TRUSTED='127.0.0.1' JWT_MAX_AGE='120' JWT_PUBKEY="$(cat "$W/pub.pem")" php "$H/add_jwt_authserver.php" >/dev/null
FRESH=$(PRIV="$W/priv.pem" php "$H/sign_jwt.php")
check "fresh token accepted" 302 "$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $FRESH")"
# Still inside exp (300s) but well past the 120s age limit.
STALE=$(PRIV="$W/priv.pem" JWT_IAT_AGE=200 php "$H/sign_jwt.php")
check "token older than max-age refused" 400 "$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $STALE")"

echo ">>> case 11: single-use tokens"
JWT_TRUSTED='127.0.0.1' JWT_SINGLE_USE=1 JWT_PUBKEY="$(cat "$W/pub.pem")" php "$H/add_jwt_authserver.php" >/dev/null
# Unique per run: the replay marker for a jti legitimately survives until the token
# expires, so reusing a fixed value would make the second run fail on the first use.
ONCE=$(PRIV="$W/priv.pem" JWT_JTI="single-use-$(date +%s)-$$" php "$H/sign_jwt.php")
check "first use accepted" 302 "$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $ONCE")"
check "second use refused" 400 "$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $ONCE")"
# A different token from the same signer still gets in.
AGAIN=$(PRIV="$W/priv.pem" php "$H/sign_jwt.php")
check "a fresh token still works" 302 "$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $AGAIN")"
JWT_TRUSTED='127.0.0.1' JWT_PUBKEY="$(cat "$W/pub.pem")" php "$H/add_jwt_authserver.php" >/dev/null

echo ">>> case 12: required-groups gate"
JWT_TRUSTED='127.0.0.1' JWT_REQUIRED_GROUPS='nobody-has-this' JWT_PUBKEY="$(cat "$W/pub.pem")" php "$H/add_jwt_authserver.php" >/dev/null
GATED=$(PRIV="$W/priv.pem" php "$H/sign_jwt.php")
check "login refused without the required group" 400 "$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $GATED")"
JWT_TRUSTED='127.0.0.1' JWT_REQUIRED_GROUPS='admins' JWT_PUBKEY="$(cat "$W/pub.pem")" php "$H/add_jwt_authserver.php" >/dev/null
check "login allowed with the required group" 302 "$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $GATED")"
JWT_TRUSTED='127.0.0.1' JWT_PUBKEY="$(cat "$W/pub.pem")" php "$H/add_jwt_authserver.php" >/dev/null

echo ">>> case 13: explicit typing (RFC 8725)"
# Same signer, same claims: only the declared kind differs. A logout token or a DPoP
# proof is not a login; an access token is what proxies such as oauth2-proxy forward.
LOGOUT_TYPED=$(PRIV="$W/priv.pem" JWT_TYP='logout+jwt' php "$H/sign_jwt.php")
check "a token typed logout+jwt is refused" 400 "$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $LOGOUT_TYPED")"
DPOP_TYPED=$(PRIV="$W/priv.pem" JWT_TYP='dpop+jwt' php "$H/sign_jwt.php")
check "a token typed dpop+jwt is refused" 400 "$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $DPOP_TYPED")"
ACCESS_TYPED=$(PRIV="$W/priv.pem" JWT_TYP='at+jwt' php "$H/sign_jwt.php")
check "an access token (at+jwt) is accepted" 302 "$(code GET "$GUI/api/sso/jwt/login?provider=jwttest" "$HDR: $ACCESS_TYPED")"

echo ">>> case 13b: what is refused before the source gate cannot fill the log"
rm -f /var/db/os-sso/ratelimit/*.json
refusals() { grep -c 'event=login_failure protocol=jwt provider=nobody' /var/log/audit/latest.log || true; }
BEFORE=$(refusals)
# A new name each time: syslog-ng folds identical lines into one by itself.
check "refused, then told to slow down" "30 400 10 429" \
    "$(seq 1 40 | xargs -P 8 -I{} curl -ks -o /dev/null -w '%{http_code}\n' "$GUI/api/sso/jwt/login?provider=nobody{}" | sort | uniq -c | xargs)"
sleep 1
AFTER=$(refusals)
check "one line for each of the first 30" 30 "$((AFTER - BEFORE))"
# The proxy itself is never slowed down: everyone signs in from its address.
TOKEN=$(PRIV="$W/priv.pem" php "$H/sign_jwt.php")
check "the proxy still gets in, past that number" "40 302" "$(seq 1 40 | xargs -P 8 -I{} curl -ks -o /dev/null -w '%{http_code}\n' "$GUI/api/sso/jwt/login?provider=jwttest" -H "$HDR: $TOKEN" | sort | uniq -c | xargs)"

echo ">>> case 14: a workload token traded for a short-lived API key"
# The token is the credential: no session, no API key. The key that comes back belongs
# to the account the API rules name, works on core's API like any other, and is deleted
# by the sweeper when its time is up.
php "$H/set_authserver.php" jwttest sso_api_exchange=1 "sso_api_users=sub=ci-runner => jwtuser" sso_api_key_minutes=5 >/dev/null
rm -f /var/db/os-sso/ratelimit/*.json
CI=$(PRIV="$W/priv.pem" JWT_SUB='ci-runner' php "$H/sign_jwt.php")
OUT=$(curl -ks -d provider=jwttest --data-urlencode "subject_token=$CI" "$GUI/api/sso/token/exchange")
KEY=$(printf '%s' "$OUT" | php -r '$j = json_decode(stream_get_contents(STDIN), true); echo ($j["api_key"] ?? "") . ":" . ($j["api_secret"] ?? "");')
case "$OUT" in *'"username":"jwtuser"'*'"expires_in":300'*) echo "  PASS a key for the mapped account"; pass=$((pass+1)) ;;
    *) echo "  FAIL no key came back ($OUT)"; fail=$((fail+1)) ;; esac
check "the key works on core's API" 200 "$(curl -ks -o /dev/null -w '%{http_code}' -u "$KEY" "$GUI/api/core/menu/search")"
OTHER=$(PRIV="$W/priv.pem" JWT_SUB='someone-else' php "$H/sign_jwt.php")
check "a token no rule matches gets nothing" 400 \
    "$(curl -ks -o /dev/null -w '%{http_code}' -d provider=jwttest --data-urlencode "subject_token=$OTHER" "$GUI/api/sso/token/exchange")"
check "nor a tampered one" 400 \
    "$(curl -ks -o /dev/null -w '%{http_code}' -d provider=jwttest --data-urlencode "subject_token=${CI}x" "$GUI/api/sso/token/exchange")"
# The account is renamed before the key ends: the key must end all the same.
check "its time is up, on an account renamed meanwhile" "aged 1" "$(php "$H/age_api_keys.php" jwtuser jwtrenamed)"
case "$(/usr/local/opnsense/scripts/OPNsense/SSO/expire_sessions.php)" in
    *"deleted 1 API key(s)"*) echo "  PASS the sweeper deletes it when its time is up"; pass=$((pass+1)) ;;
    *) echo "  FAIL the sweeper deleted no key"; fail=$((fail+1)) ;; esac
check "and it works no more" 401 "$(curl -ks -o /dev/null -w '%{http_code}' -u "$KEY" "$GUI/api/core/menu/search")"
php "$H/age_api_keys.php" jwtrenamed jwtuser >/dev/null
php "$H/set_authserver.php" jwttest sso_api_exchange= sso_api_users= sso_api_key_minutes= >/dev/null

echo ""
echo ">>> RESULT: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
