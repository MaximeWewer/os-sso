<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The account is checked against config.xml as it is on disk when the session opens,
 * not as this request loaded it before the IdP round-trip.
 */

use OPNsense\Core\Config;
use OPNsense\SSO\SessionEstablisher;
use OPNsense\SSO\Test\Tree;

T::group('SessionEstablisher: the account is checked as it stands now');

Tree::build([
    ['name' => 'alice', 'uid' => '2000', 'scrambled_password' => '1'],
    ['name' => 'bob', 'uid' => '2001', 'scrambled_password' => '1', 'disabled' => '1'],
], []);
$_SESSION = [];
$before = Config::$reloads;
(new SessionEstablisher())->establish('alice', 'kc');
eq('alice', $_SESSION['Username'] ?? '', 'an enabled account gets its session');
truthy(Config::$reloads >= $before + 2, 'after reading config.xml from disk, before and after the session is recorded');
$_SESSION = [];
throws(fn() => (new SessionEstablisher())->establish('bob', 'kc'), 'missing, disabled or expired', 'a disabled one does not');
falsy(isset($_SESSION['Username']), 'and is left without a username');
$_SESSION = [];
