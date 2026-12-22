<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * A VPN login link alone must not approve a tunnel: the browser has to post back the
 * token the confirmation page minted, once, for that VPN session.
 */

use OPNsense\SSO\VpnLoginGuard;

T::group('VpnLoginGuard: the link alone does not approve a tunnel');

$_SESSION = [];
$_POST = [];
$_SERVER['REQUEST_METHOD'] = 'GET';
falsy(VpnLoginGuard::confirmed('abc123'), 'following the link is not a confirmation');

$page = VpnLoginGuard::page('abc123', '/api/sso/oidc/login?provider=kc&vpn=abc123', '203.0.113.7');
truthy(str_contains($page, '203.0.113.7'), 'the page names the address the VPN client connects from');
truthy(str_contains($page, "action='/api/sso/oidc/login?provider=kc&amp;vpn=abc123'"), 'and posts back to the login');
preg_match("/name='vpn_token' value='([0-9a-f]+)'/", $page, $m);
$token = $m[1] ?? '';

$_SERVER['REQUEST_METHOD'] = 'POST';
$_POST = ['vpn_token' => 'f00'];
falsy(VpnLoginGuard::confirmed('abc123'), 'a wrong token is not a confirmation');
$_POST = ['vpn_token' => $token];
falsy(VpnLoginGuard::confirmed('def456'), 'nor is the token of another VPN session');
truthy(VpnLoginGuard::confirmed('abc123'), 'the token the page minted confirms its own session');
falsy(VpnLoginGuard::confirmed('abc123'), 'once');

$_SERVER['REQUEST_METHOD'] = 'GET';
$_POST = [];
$_SESSION = [];
$xss = VpnLoginGuard::page('x', "/a?'><script>", "<b>");
falsy(str_contains($xss, '<script>') || str_contains($xss, '<b>'), 'what the page shows is escaped');
