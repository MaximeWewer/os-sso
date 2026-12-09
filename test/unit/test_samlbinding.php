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
