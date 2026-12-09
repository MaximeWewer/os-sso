<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use OPNsense\SSO\Migrations\M1_0_8;
use OPNsense\SSO\Test\Tree;

require_once dirname(__DIR__, 2) . '/src/opnsense/mvc/app/models/OPNsense/SSO/Migrations/M1_0_8.php';

T::group('Migration 1.0.8: page-system-sso-logout follows page-system-login-logout');

$root = Tree::build(
    [
        ['name' => 'viewer', 'uid' => '2000', 'priv' => ['page-system-login-logout']],
        ['name' => 'nobody', 'uid' => '2001', 'priv' => ['page-diagnostics-log']],
        ['name' => 'plain', 'uid' => '2002'],
    ],
    [
        ['name' => 'readonly', 'gid' => '2000', 'priv' => ['page-status-interfaces,page-system-login-logout']],
        ['name' => 'split', 'gid' => '2001', 'priv' => ['page-diagnostics-log', 'page-system-login-logout']],
        ['name' => 'done', 'gid' => '2002', 'priv' => ['page-system-login-logout,page-system-sso-logout']],
        ['name' => 'nologout', 'gid' => '2003', 'priv' => ['page-status-interfaces']],
        ['name' => 'bare', 'gid' => '2004'],
    ]
);

(new M1_0_8())->run(null);

$privs = function (?\SimpleXMLElement $node): array {
    $out = [];
    foreach ($node->priv ?? [] as $priv) {
        $out[] = (string)$priv;
    }
    return $out;
};

eq(
    ['page-status-interfaces,page-system-login-logout,page-system-sso-logout'],
    $privs(Tree::group($root, 'readonly')),
    'a group holding the core privilege in a list gets the new one appended'
);
eq(
    ['page-diagnostics-log', 'page-system-login-logout,page-system-sso-logout'],
    $privs(Tree::group($root, 'split')),
    'with several <priv> elements, the one holding the core privilege gets it'
);
eq(
    ['page-system-login-logout,page-system-sso-logout'],
    $privs(Tree::group($root, 'done')),
    'a group that already has it is left alone'
);
eq(['page-status-interfaces'], $privs(Tree::group($root, 'nologout')), 'a group without Logout gets nothing');
eq([], $privs(Tree::group($root, 'bare')), 'a group with no privileges gets nothing');
eq(
    ['page-system-login-logout,page-system-sso-logout'],
    $privs(Tree::user($root, 'viewer')),
    'an account holding the core privilege directly gets it too'
);
eq(['page-diagnostics-log'], $privs(Tree::user($root, 'nobody')), 'an account without Logout gets nothing');
eq([], $privs(Tree::user($root, 'plain')), 'an account with no privileges gets nothing');

(new M1_0_8())->run(null);
eq(
    ['page-status-interfaces,page-system-login-logout,page-system-sso-logout'],
    $privs(Tree::group($root, 'readonly')),
    'running it again adds nothing'
);
