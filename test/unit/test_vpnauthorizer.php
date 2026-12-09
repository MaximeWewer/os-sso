<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use OPNsense\Core\Backend;
use OPNsense\SSO\VpnAuthorizer;

T::group('VpnAuthorizer: the verdict names the provider the login was completed at');

Backend::$calls = [];
VpnAuthorizer::authorize('ABCdef01', 'alice', '203.0.113.7', 'Corp IdP');
[$action, $params] = Backend::$calls[0];
eq('sso vpn_verdict', $action, 'the verdict goes through configd');
eq(['def01', '1', '203.0.113.7', 'alice', hash('sha256', 'Corp IdP')], $params, 'with the provider as a SHA-256');
eq(
    hash('sha256', 'its provider'),
    VpnAuthorizer::providerSum("it's provider"),
    'hashed as vpn.conf holds it, single quotes dropped'
);

$threw = false;
try {
    VpnAuthorizer::authorize('', 'alice', '203.0.113.7', 'Corp IdP');
} catch (\RuntimeException $e) {
    $threw = true;
}
truthy($threw, 'an empty session id is refused before configd');
