<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use OPNsense\SSO\Protocol\OidcProtocol;

T::group('OIDC: required subject claim');

$oidc = new OidcProtocol([
    'issuer' => 'https://idp.example',
    'client_id' => 'firewall',
]);
$assertSubject = new ReflectionMethod($oidc, 'assertSubject');

nothrow(
    fn() => $assertSubject->invoke($oidc, (object)['sub' => '248289761001']),
    'a stable ASCII subject is accepted'
);
throws(
    fn() => $assertSubject->invoke($oidc, (object)[]),
    'no valid sub',
    'a missing subject is refused'
);
throws(
    fn() => $assertSubject->invoke($oidc, (object)['sub' => '']),
    'no valid sub',
    'an empty subject is refused'
);
throws(
    fn() => $assertSubject->invoke($oidc, (object)['sub' => ['not', 'scalar']]),
    'no valid sub',
    'a structured subject is refused'
);
throws(
    fn() => $assertSubject->invoke($oidc, (object)['sub' => str_repeat('a', 256)]),
    'no valid sub',
    'a subject longer than the OIDC limit is refused'
);
throws(
    fn() => $assertSubject->invoke($oidc, (object)['sub' => "line\nbreak"]),
    'no valid sub',
    'a subject containing a control character is refused'
);

T::group('OIDC and JWT: an email username counts only when the IdP vouches for it');

foreach ([OidcProtocol::class, \OPNsense\SSO\Protocol\JwtProtocol::class] as $class) {
    $of = function (string $claim, array $claims) use ($class): bool {
        $protocol = new $class([
            'issuer' => 'https://idp.example',
            'client_id' => 'firewall',
            'audience' => 'firewall',
            'jwks_url' => 'https://idp.example/jwks',
            'username_claim' => $claim,
        ]);
        return (new ReflectionMethod($protocol, 'toIdentity'))
            ->invoke($protocol, $claims + ['sub' => 's', 'email' => 'a@corp.example'])->usernameUnverified;
    };
    $name = substr(strrchr($class, '\\'), 1);
    truthy($of('email', []), "{$name}: no email_verified");
    truthy($of('email', ['email_verified' => false]), "{$name}: email_verified false");
    falsy($of('email', ['email_verified' => true]), "{$name}: email_verified true");
    falsy($of('preferred_username', ['preferred_username' => 'a@corp.example']), "{$name}: another claim is the IdP's own");
}
