<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use OPNsense\SSO\Protocol\SamlProtocol;

T::group('SAML: a response is only accepted from the browser that asked for it');

$id = 'ONELOGIN_0123456789abcdef';
$name = SamlProtocol::bindingCookie($id);
truthy(preg_match('/^os_sso_saml_[0-9a-f]{16}$/', $name) === 1, 'one cookie per request, with a name PHP keeps as is');
truthy($name !== SamlProtocol::bindingCookie('ONELOGIN_other'), 'two logins in flight do not share it');

$value = bin2hex(random_bytes(32));
$state = ['provider' => 'idp', 'bind' => hash('sha256', $value)];
$refused = function (array $cookies) use ($id, $state): bool {
    try {
        SamlProtocol::assertSameBrowser($id, $state, $cookies);
        return false;
    } catch (\RuntimeException $e) {
        return true;
    }
};
falsy($refused([$name => $value]), 'the browser holding the cookie is accepted');
truthy($refused([]), 'a browser without it is refused');
truthy($refused([$name => 'x' . $value]), 'a wrong value is refused');
truthy($refused([SamlProtocol::bindingCookie('ONELOGIN_other') => $value]), 'another login\'s cookie is refused');
SamlProtocol::assertSameBrowser($id, ['provider' => 'idp'], []);
SamlProtocol::assertSameBrowser($id, ['provider' => 'idp', 'bind' => ''], []);
T::ok('a login bound to nothing (plain-HTTP GUI, or started before the upgrade) is not refused');

T::group('SAML: an accepted assertion stays refused for as long as it is valid');

if (!stateDirUsable()) {
    T::skip('the group', 'needs a writable /var/db/os-sso');
} else {
    $saml = new SamlProtocol(['provider_name' => 'kc', 'base_url' => 'https://fw.example']);
    $guard = new ReflectionMethod($saml, 'guardAssertionReplay');
    $expiry = new ReflectionMethod(SamlProtocol::class, 'markerExpiry');
    $dir = (new ReflectionMethod(SamlProtocol::class, 'stateDir'))->invoke(null);

    $id = '_assertion-' . bin2hex(random_bytes(8));
    $guard->invoke($saml, $id, time() + 3600);
    $marker = $dir . '/seen-' . hash('sha256', $id) . '.json';
    $left = $expiry->invoke(null, $marker) - time();
    truthy($left > 3700 && $left <= 3780, "kept until the assertion's NotOnOrAfter, plus clock drift (got {$left}s)");
    touch($marker, time() - 3000); // older than the old ten-minute window
    throws(fn() => $guard->invoke($saml, $id, time() + 3600), 'replay detected', 'a replay past ten minutes is still refused');

    $id2 = '_assertion-' . bin2hex(random_bytes(8));
    $guard->invoke($saml, $id2, null);
    $left = $expiry->invoke(null, $dir . '/seen-' . hash('sha256', $id2) . '.json') - time();
    truthy($left > 500 && $left <= 600, "without a NotOnOrAfter, ten minutes (got {$left}s)");

    $id3 = '_assertion-' . bin2hex(random_bytes(8));
    $guard->invoke($saml, $id3, time() + 365 * 86400);
    $left = $expiry->invoke(null, $dir . '/seen-' . hash('sha256', $id3) . '.json') - time();
    truthy($left <= 7 * 86400, 'and never more than a week');

    foreach ([$id, $id2, $id3] as $gone) {
        @unlink($dir . '/seen-' . hash('sha256', $gone) . '.json');
    }
}
