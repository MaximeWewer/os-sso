<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use Firebase\JWT\JWT;
use OPNsense\SSO\JwkSet;

$b64 = fn(string $bin): string => rtrim(strtr(base64_encode($bin), '+/', '-_'), '=');

$rsa = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
openssl_pkey_export($rsa, $rsaPem);
$rsaDetails = openssl_pkey_get_details($rsa)['rsa'];
// The shape Microsoft Entra ID publishes: kty/use/kid/n/e, and no "alg".
$rsaJwk = ['kty' => 'RSA', 'use' => 'sig', 'kid' => 'r1', 'n' => $b64($rsaDetails['n']), 'e' => $b64($rsaDetails['e'])];

$ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
openssl_pkey_export($ec, $ecPem);
$ecDetails = openssl_pkey_get_details($ec)['ec'];
$ecJwk = ['kty' => 'EC', 'use' => 'sig', 'kid' => 'e1', 'crv' => 'P-256', 'x' => $b64($ecDetails['x']), 'y' => $b64($ecDetails['y'])];

$claims = ['sub' => 'u1', 'exp' => time() + 60];

T::group('JwkSet: a JWKS whose keys carry no "alg" (Microsoft Entra ID)');

$keys = nothrow(fn() => JwkSet::parse(['keys' => [$rsaJwk]], ['RS256']), 'an RSA key without alg parses');
eq('RS256', $keys['r1']->getAlgorithm() ?? null, 'it takes the advertised RS256');
$decoded = nothrow(
    fn() => JWT::decode(JWT::encode($claims, $rsaPem, 'RS256', 'r1'), $keys),
    'an RS256 token verifies against it'
);
eq('u1', $decoded->sub ?? null, 'and its claims come through');

$keys = JwkSet::parse(['keys' => [$rsaJwk]], []);
eq('RS256', $keys['r1']->getAlgorithm(), 'RS256 when the issuer advertises nothing');

$keys = JwkSet::parse(['keys' => [$rsaJwk]], ['ES256', 'RS512', 'RS256']);
eq('RS512', $keys['r1']->getAlgorithm(), 'an RSA key takes the first advertised RSA algorithm');
$keys = JwkSet::parse(['keys' => [$rsaJwk]], ['PS256', 'RS256']);
eq('RS256', $keys['r1']->getAlgorithm(), 'but never PS256, which nothing shipped can verify');

T::group('JwkSet: a mixed set gets an algorithm per key type');

// A single default for the whole set (what php-jwt offers) would label the EC key RS256
// here, and nothing signed by it would ever verify.
$keys = JwkSet::parse(['keys' => [$rsaJwk, $ecJwk]], ['RS256', 'ES256']);
eq('RS256', $keys['r1']->getAlgorithm(), 'the RSA key is RS256');
eq('ES256', $keys['e1']->getAlgorithm(), 'the P-256 key is ES256, whatever comes first in the list');
$decoded = nothrow(
    fn() => JWT::decode(JWT::encode($claims, $ecPem, 'ES256', 'e1'), $keys),
    'an ES256 token verifies against the mixed set'
);
eq('u1', $decoded->sub ?? null, 'and its claims come through');

T::group('JwkSet: what it must not do');

$keys = JwkSet::parse(['keys' => [$rsaJwk + ['alg' => 'RS384']]], ['RS256']);
eq('RS384', $keys['r1']->getAlgorithm(), 'an explicit "alg" on the key is kept');

$keys = JwkSet::parse(['keys' => [$rsaJwk]], ['HS256', 'none']);
eq('RS256', $keys['r1']->getAlgorithm(), 'an advertised HS256/none is never given to a key');

// An "oct" key without alg would become an HMAC secret if it borrowed a default.
$keys = JwkSet::parse(['keys' => [$rsaJwk, ['kty' => 'oct', 'kid' => 'o1', 'k' => $b64('secret')]]], ['HS256']);
eq(['r1'], array_keys($keys), 'an oct key without alg is dropped, the rest of the set survives');

$keys = JwkSet::parse(['keys' => [$rsaJwk, array_merge($ecJwk, ['crv' => 'P-521'])]], []);
eq(['r1'], array_keys($keys), 'a key on an unsupported curve is dropped, not fatal to the set');

throws(fn() => JwkSet::parse(['keys' => []], []), 'did not contain any keys', 'an empty set is still refused');

T::group('EC keys whose coordinates start with a zero byte');

// OpenSSL drops leading zero bytes from a coordinate, so about one P-256 key in 64 has a
// short x or y. Published short, a strict IdP refuses our key; received short, php-jwt
// could not build the IdP's. Find such a key rather than wait for one.
$short = null;
for ($i = 0; $i < 4000 && $short === null; $i++) {
    $k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    $d = openssl_pkey_get_details($k)['ec'];
    if (strlen($d['x']) < 32 || strlen($d['y']) < 32) {
        openssl_pkey_export($k, $shortPem);
        $short = $d;
    }
}
if ($short === null) {
    T::skip('the group', 'no key with a short coordinate turned up');
} else {
    $published = OPNsense\SSO\ClientAuth::publicJwks($shortPem, 'ES256', 'c1')['keys'][0];
    eq(
        [43, 43],
        [strlen($published['x']), strlen($published['y'])],
        'our published key carries full-length coordinates'
    );
    $shortJwk = ['kty' => 'EC', 'kid' => 's1', 'crv' => 'P-256', 'x' => $b64($short['x']), 'y' => $b64($short['y'])];
    $keys = JwkSet::parse(['keys' => [$shortJwk]], ['ES256']);
    $decoded = nothrow(
        fn() => JWT::decode(JWT::encode($claims, $shortPem, 'ES256', 's1'), $keys),
        'an IdP key published short still verifies'
    );
    eq('u1', $decoded->sub ?? null, 'with its claims');
}

T::group('RSA-PSS: refused up front, not deep inside php-jwt');

// php-jwt verifies PS* only with phpseclib, which the package does not ship.
$psToken = JWT::encode($claims, $rsaPem, 'RS256', 'r1');
$psToken = rtrim(strtr(base64_encode('{"alg":"PS256","typ":"JWT","kid":"r1"}'), '+/', '-_'), '=')
    . substr($psToken, strpos($psToken, '.'));
throws(fn() => JwkSet::algorithm($psToken, []), 'not allowed', 'a PS256 token is refused with no allowlist');
throws(fn() => JwkSet::algorithm($psToken, ['PS256']), 'not allowed', 'and even when the issuer advertises it');
throws(
    fn() => JwkSet::parse(['keys' => [$rsaJwk]], ['PS256'], $psToken),
    'not allowed',
    'so it never reaches php-jwt'
);
