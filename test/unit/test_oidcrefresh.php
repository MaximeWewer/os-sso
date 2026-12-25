<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Asking the IdP, with the login's refresh token, whether it still stands behind a
 * session -- and who it says the user is now.
 */

use Firebase\JWT\JWT;
use OPNsense\SSO\Protocol\OidcErrorResponse;
use OPNsense\SSO\Protocol\OidcProtocol;

T::group('OIDC refresh: what the IdP answers');

if (!stateDirUsable()) {
    T::skip('OIDC refresh', 'state directory unavailable');
    return;
}
$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
openssl_pkey_export($key, $pem);
$b64u = fn(string $raw): string => rtrim(strtr(base64_encode($raw), '+/', '-_'), '=');
$details = openssl_pkey_get_details($key)['rsa'];

$oidc = new OidcProtocol([
    'issuer' => 'https://idp.example', 'client_id' => 'firewall', 'client_secret' => 's3cret',
    'token_auth_method' => 'client_secret_post', 'max_age' => 300,
]);
(new ReflectionMethod($oidc, 'cacheSet'))->invoke($oidc, 'jwks_https://idp.example/refresh-jwks', ['keys' => [[
    'kty' => 'RSA', 'kid' => 'k1', 'alg' => 'RS256', 'n' => $b64u($details['n']), 'e' => $b64u($details['e']),
]]]);
$disco = [
    'issuer' => 'https://idp.example', 'jwks_uri' => 'https://idp.example/refresh-jwks',
    'token_endpoint' => 'https://idp.example/token', 'authorization_endpoint' => 'https://idp.example/auth',
    'id_token_signing_alg_values_supported' => ['RS256'],
];
$discovery = new ReflectionProperty($oidc, 'discovery');
$discovery->setValue($oidc, $disco);

// Refreshed ID tokens carry the original auth_time and no nonce (OIDC Core 12.2).
$idToken = fn(string $sub, array $extra = []) => JWT::encode($extra + [
    'iss' => 'https://idp.example', 'aud' => 'firewall', 'sub' => $sub, 'iat' => time(), 'exp' => time() + 60,
    'auth_time' => time() - 7200, 'groups' => ['staff'],
], $pem, 'RS256', 'k1');

$sent = [];
$answer = [];
OidcProtocol::$transport = function (string $url, ?string $body, array $headers) use (&$sent, &$answer) {
    $sent[] = ['url' => $url, 'body' => $body];
    $next = array_shift($answer);
    return [$next[0], [], is_string($next[1]) ? $next[1] : json_encode($next[1])];
};

$answer = [[200, ['access_token' => 'at2', 'refresh_token' => 'rt2', 'id_token' => $idToken('alice')]]];
$out = $oidc->refresh('rt1', '');
parse_str((string)$sent[0]['body'], $form);
eq(['https://idp.example/token', 'refresh_token', 'rt1'], [$sent[0]['url'], $form['grant_type'] ?? '', $form['refresh_token'] ?? ''], 'a refresh_token grant, with the recorded token');
eq('s3cret', $form['client_secret'] ?? '', 'authenticated as the client, as the code exchange is');
eq('rt2', $out['refresh_token'], 'a rotated token is the one to keep');
eq(['staff'], $out['identity']->groups ?? null, 'and the identity is read from the new ID token, its missing nonce and old auth_time not held against it');

$answer = [[200, ['access_token' => 'at3', 'id_token' => $idToken('alice')]]];
eq('rt1', $oidc->refresh('rt1', '')['refresh_token'], 'no new refresh token: the old one stays');

$answer = [[200, ['access_token' => 'at4', 'refresh_token' => 'rt5', 'id_token' => $idToken('mallory')]]];
eq('mallory', $oidc->refresh('rt1', '')['identity']->subject ?? null, 'the subject it names is reported, for the caller to compare');

$answer = [[400, ['error' => 'invalid_grant', 'error_description' => 'Session not active']]];
try {
    $oidc->refresh('rt1', '');
    truthy(false, 'a refused refresh throws');
} catch (OidcErrorResponse $e) {
    eq('invalid_grant', $e->error, 'a refusal names its OAuth error');
}
$answer = [[503, '<html>down</html>']];
try {
    $oidc->refresh('rt1', '');
    truthy(false, 'an outage throws');
} catch (OidcErrorResponse $e) {
    truthy(false, 'an outage is not an OAuth refusal');
} catch (RuntimeException $e) {
    truthy(str_contains($e->getMessage(), 'HTTP 503'), 'an outage is just an error: it says nothing about the session');
}

T::group('OIDC refresh: without a new ID token');

$answer = [[200, ['access_token' => 'at6', 'refresh_token' => 'rt6']]];
eq(['refresh_token' => 'rt6', 'identity' => null, 'error' => ''], $oidc->refresh('rt1', ''), 'no userinfo endpoint: only renewal, no identity');

$discovery->setValue($oidc, $disco + ['userinfo_endpoint' => 'https://idp.example/userinfo']);
$answer = [
    [200, ['access_token' => 'at7', 'token_type' => 'Bearer']],
    [200, ['sub' => 'alice', 'groups' => ['contractors']]],
];
eq(['contractors'], $oidc->refresh('rt1', '')['identity']->groups ?? null, 'the userinfo answer is the identity');
$answer = [
    [200, ['access_token' => 'at8', 'token_type' => 'Bearer']],
    [200, ['sub' => 'mallory', 'groups' => ['admins']]],
];
eq('mallory', $oidc->refresh('rt1', '')['identity']->subject ?? null, 'with its subject, whoever it names');
throws(fn() => $oidc->refresh('', ''), 'no refresh token', 'nothing to refresh with');
$answer = [[200, ['access_token' => 'at9', 'refresh_token' => 'rt9', 'token_type' => 'Bearer']], [503, 'down']];
$out = $oidc->refresh('rt1', '');
eq(['rt9', null], [$out['refresh_token'], $out['identity']], 'userinfo is down: the rotated token, and no identity');
truthy($out['error'] !== '', 'which is reported as no answer');

T::group('OIDC refresh: with DPoP');

$dpopKey = (new \OPNsense\SSO\DPoP())->privateKeyPem();
$seen = [];
OidcProtocol::$transport = function (string $url, ?string $body, array $headers) use (&$seen, &$answer) {
    $seen[] = implode("\n", $headers);
    $next = array_shift($answer);
    return [$next[0], [], json_encode($next[1])];
};
$answer = [
    [200, ['access_token' => 'at10', 'token_type' => 'DPoP']],
    [200, ['sub' => 'alice', 'groups' => ['staff']]],
];
eq(['staff'], $oidc->refresh('rt1', $dpopKey)['identity']->groups ?? null, 'the identity comes from userinfo');
truthy(str_contains($seen[1], 'Authorization: DPoP at10') && str_contains($seen[1], "\nDPoP: "), 'asked with the bound token and a proof');
$seen = [];
$answer = [[200, ['access_token' => 'at11', 'token_type' => 'Bearer']], [200, ['sub' => 'alice', 'groups' => []]]];
$oidc->refresh('rt1', '');
truthy(str_contains($seen[1], 'Authorization: Bearer at11'), 'and the next session, without DPoP, does not inherit the key');
OidcProtocol::$transport = function (string $url, ?string $body, array $headers) use (&$sent, &$answer) {
    $sent[] = ['url' => $url, 'body' => $body];
    $next = array_shift($answer);
    return [$next[0], [], is_string($next[1]) ? $next[1] : json_encode($next[1])];
};

T::group('OIDC groups: unknown is not none');

$bare = fn(array $extra = []) => JWT::encode($extra + [
    'iss' => 'https://idp.example', 'aud' => 'firewall', 'sub' => 'alice', 'iat' => time(), 'exp' => time() + 60, 'auth_time' => time(),
], $pem, 'RS256', 'k1');
$after = function (string $idToken, array $userinfo) use ($oidc, &$answer) {
    $answer = [[200, ['access_token' => 'at', 'token_type' => 'Bearer', 'id_token' => $idToken]], $userinfo];
    $id = $oidc->refresh('rt1', '')['identity'];
    return [$id->groups, $id->groupsUnknown];
};
eq([['vpn'], false], $after($bare(), [200, ['sub' => 'alice', 'groups' => ['vpn']]]), 'userinfo gives them');
eq([[], false], $after($bare(), [200, ['sub' => 'alice']]), 'userinfo answers without any: none');
eq([[], true], $after($bare(), [503, 'down']), 'userinfo is down: unknown');
eq([[], true], $after($bare(), [200, '<html>maintenance</html>']), 'or answers with something else');
eq([['staff'], false], $after($bare(['groups' => ['staff']]), [503, 'down']), 'down, but the ID token had them');
$overage = ['_claim_names' => ['groups' => 'src1'], '_claim_sources' => ['src1' => ['endpoint' => 'https://graph.microsoft.com/v1.0/x']]];
eq([[], true], $after($bare($overage), [200, ['sub' => 'alice']]), 'an overage claim nobody followed: unknown');

OidcProtocol::$transport = null;

T::group('OIDC PAR: when it is used');

$usePar = fn(bool $asked, array $extra) => (new ReflectionMethod($oidc, 'usePar'))->invoke(new OidcProtocol([
    'issuer' => 'https://idp.example', 'client_id' => 'firewall', 'use_par' => $asked,
]), $disco + $extra);
$par = ['pushed_authorization_request_endpoint' => 'https://idp.example/par'];
truthy($usePar(true, $par), 'asked for, and published');
falsy($usePar(false, $par), 'published, not asked for');
truthy($usePar(false, $par + ['require_pushed_authorization_requests' => true]), 'required by the IdP');
falsy($usePar(true, []), 'asked for but not published: through the browser, with a warning in the log');

T::group('OIDC device authorization (RFC 8628)');

$discovery->setValue($oidc, $disco + ['device_authorization_endpoint' => 'https://idp.example/device']);
OidcProtocol::$transport = function (string $url, ?string $body, array $headers) use (&$sent, &$answer) {
    $sent[] = ['url' => $url, 'body' => $body];
    $next = array_shift($answer);
    return [$next[0], [], is_string($next[1]) ? $next[1] : json_encode($next[1])];
};
$sent = [];
$answer = [[200, [
    'device_code' => 'dc1', 'user_code' => 'WDJB-MJHT', 'verification_uri' => 'https://idp.example/device',
    'verification_uri_complete' => 'https://idp.example/device?user_code=WDJB-MJHT', 'expires_in' => 600, 'interval' => 1,
]]];
$start = $oidc->startDeviceAuthorization();
eq(['dc1', 'WDJB-MJHT', 5], [$start['device_code'], $start['user_code'], $start['interval']], 'a code to show, polled no faster than every 5 s');
eq('https://idp.example/device', $sent[0]['url'], 'asked at the device endpoint, as the client');
$answer = [[200, ['device_code' => 'dc1', 'user_code' => 'X', 'verification_uri' => 'http://idp.example/device']]];
throws(fn() => $oidc->startDeviceAuthorization(), 'non-https verification', 'a verification URI that is not https is refused');

$answer = [[400, ['error' => 'authorization_pending']]];
eq('authorization_pending', $oidc->pollDeviceAuthorization('dc1')['status'], 'not approved yet');
$answer = [[400, ['error' => 'slow_down']]];
eq('slow_down', $oidc->pollDeviceAuthorization('dc1')['status'], 'asked too fast');
$answer = [[400, ['error' => 'access_denied']]];
throws(fn() => $oidc->pollDeviceAuthorization('dc1'), 'access_denied', 'the user said no');
$answer = [[200, ['access_token' => 'at', 'id_token' => $idToken('alice')]]];
$sent = [];
$done = $oidc->pollDeviceAuthorization('dc1');
parse_str((string)$sent[0]['body'], $form);
eq('urn:ietf:params:oauth:grant-type:device_code', $form['grant_type'] ?? '', 'polled with the device_code grant');
eq(['ok', 'alice'], [$done['status'], $done['identity']->subject ?? ''], 'approved: the identity from its ID token');
OidcProtocol::$transport = null;
