<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The icon endpoint is pre-auth and makes the firewall fetch something. An internal IdP
 * is a normal place to fetch it from; the firewall itself and link-local services never
 * are.
 */

use OPNsense\SSO\FaviconProxy;

T::group('FaviconProxy: which addresses an icon may come from');

$blocked = new ReflectionMethod(FaviconProxy::class, 'isBlockedHost');
foreach (['192.168.1.10', '10.0.0.5', '172.16.4.4', 'fd00::10', '8.8.8.8', '2606:4700::1'] as $ip) {
    falsy($blocked->invoke(null, $ip), "an IdP at $ip has its icon");
}
$never = ['127.0.0.1', 'localhost', '169.254.169.254', '0.0.0.0', '240.0.0.1', '::1', '[::1]', '::', 'fe80::1',
    '::ffff:127.0.0.1', '::ffff:169.254.169.254', ''];
foreach ($never as $ip) {
    truthy($blocked->invoke(null, $ip), "nothing is fetched from '$ip'");
}
