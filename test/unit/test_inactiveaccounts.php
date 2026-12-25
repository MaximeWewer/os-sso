<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Disabling accounts nobody has signed in to: only the ones os-sso created, only when
 * every provider bound to them asks for it, never on a CARP backup, with a clock that
 * starts when the feature finds an account rather than at the epoch -- and the account
 * comes back at the person's next allowed login.
 */

use OPNsense\SSO\AuditLog;
use OPNsense\SSO\Deprovisioner;
use OPNsense\SSO\InactiveAccounts;
use OPNsense\SSO\LastLogin;
use OPNsense\SSO\LocalAccountWriter;
use OPNsense\SSO\Test\Tree;

/** A tree with the given users and SSO servers; uuids from the 'uuid' key. */
function inactiveTree(array $users, array $servers): \SimpleXMLElement
{
    $uuids = [];
    foreach ($users as $i => $user) {
        $uuids[$i] = $user['uuid'] ?? '';
        unset($users[$i]['uuid']);
    }
    $root = Tree::build($users);
    $i = 0;
    foreach ($root->system->user as $node) {
        if ($uuids[$i] !== '') {
            $node->addAttribute('uuid', $uuids[$i]);
        }
        $i++;
    }
    foreach ($servers as $fields) {
        $node = $root->system->addChild('authserver');
        foreach ($fields as $key => $value) {
            $node->addChild($key, $value);
        }
    }
    return $root;
}

$owned = fn(string $name, string $uid, string|array $subject, array $extra = []) => array_merge([
    'name' => $name, 'uid' => $uid, 'uuid' => 'uuid-' . $name, 'scrambled_password' => '1',
    'sso_owned' => '1', 'sso_subject' => $subject,
], $extra);

T::group('InactiveAccounts: which accounts a limit applies to');

eq([], InactiveAccounts::validateDays(''), 'the field may stay empty');
eq([], InactiveAccounts::validateDays('90'), 'or hold a number of days');
eq(1, count(InactiveAccounts::validateDays('-1')), 'not a negative one');
eq(1, count(InactiveAccounts::validateDays('3651')), 'nor beyond ten years');

$root = inactiveTree(
    [
        $owned('alice', '2300', 'kc|a'),
        ['name' => 'linked', 'uid' => '2301', 'scrambled_password' => '1', 'sso_subject' => 'kc|l'],
        $owned('scimmed', '2302', 'kc|s', ['scim_ref' => 'kc|ext-1']),
        $owned('carol', '2303', 'kc|c', ['scrambled_password' => '', 'password' => '$2y$10$abcdefghijklmnopqrstuv']),
        $owned('both', '2304', ['kc|b', 'saml|b']),
        $owned('wide', '2305', ['kc|w', 'entra|w']),
        $owned('nobind', '2306', ''),
    ],
    [
        ['type' => 'oidc', 'name' => 'kc', 'sso_inactive_days' => '90'],
        ['type' => 'saml', 'name' => 'saml'],
        ['type' => 'oidc', 'name' => 'entra', 'sso_inactive_days' => '180'],
        ['type' => 'ldap', 'name' => 'ad', 'sso_inactive_days' => '5'],
    ]
);
$policies = InactiveAccounts::policies();
eq(['kc' => 90, 'entra' => 180], $policies, 'only SSO servers with a limit set count');
$accounts = new LocalAccountWriter();
$limit = fn(string $name) => InactiveAccounts::limitFor(Tree::user($root, $name), $policies, $accounts);
eq(90, $limit('alice'), 'an account os-sso created takes its provider\'s limit');
eq(0, $limit('linked'), 'one an operator linked by hand is left alone');
eq(0, $limit('scimmed'), 'so is one the directory provisions');
eq(0, $limit('carol'), 'and one with a local password');
eq(0, $limit('both'), 'a second provider without a limit keeps the account');
eq(180, $limit('wide'), 'with a limit on each, the largest applies');
eq(0, $limit('nobind'), 'an account bound to no provider has no limit');

T::group('InactiveAccounts: the sweep');

if (!stateDirUsable()) {
    T::skip('the group', 'needs a writable /var/db/os-sso for the config lock');
} else {
    $lines = [];
    AuditLog::$sink = function (int $priority, string $line) use (&$lines) {
        $lines[] = [$priority, $line];
    };
    $suiteFile = LastLogin::$file;
    LastLogin::$file = tempnam(sys_get_temp_dir(), 'sso-lastlogin');
    @unlink(LastLogin::$file);
    InactiveAccounts::$isBackup = fn() => false;

    $now = 1800000000;
    $root = inactiveTree(
        [$owned('alice', '2300', 'kc|a'), $owned('bob', '2301', 'kc|b'), $owned('dan', '2302', 'kc|d')],
        [['type' => 'oidc', 'name' => 'kc', 'sso_inactive_days' => '90']]
    );
    LastLogin::touch(Tree::user($root, 'alice'), $now - 91 * 86400);
    LastLogin::touch(Tree::user($root, 'bob'), $now - 89 * 86400);

    eq(1, InactiveAccounts::sweep($now), 'one account is past its limit');
    eq('1', (string)Tree::user($root, 'alice')->disabled, 'it is disabled');
    truthy(Deprovisioner::isDeprovisioned(Tree::user($root, 'alice')), 'stamped as os-sso\'s doing, so a login can undo it');
    eq('', (string)Tree::user($root, 'bob')->disabled, 'one inside its limit is not');
    eq('', (string)Tree::user($root, 'dan')->disabled, 'nor one never seen before');
    eq($now, LastLogin::of(Tree::user($root, 'dan')), 'whose clock starts now');
    eq(1, \OPNsense\Core\Config::$saves, 'config.xml is saved once');
    eq([['auth user changed', ['alice']]], array_values(array_filter(
        \OPNsense\Core\Backend::$calls,
        fn($c) => $c[0] === 'auth user changed'
    )), 'and the system told about the account');
    $event = array_values(array_filter($lines, fn($l) => str_contains($l[1], 'account_inactive_disabled')));
    eq(
        [LOG_WARNING, 'os-sso: event=account_inactive_disabled provider=kc user=alice last_login=' . gmdate('Y-m-d', $now - 91 * 86400) . ' days=90 sessions_ended=0'],
        $event[0] ?? null,
        'the audit log says who, since when and under which limit'
    );

    eq(0, InactiveAccounts::sweep($now + 60), 'a disabled account is not disabled twice');

    $revived = Deprovisioner::reviveNode(Tree::user($root, 'alice'), new LocalAccountWriter());
    truthy($revived, 'the next allowed login enables it again');
    eq('0', (string)Tree::user($root, 'alice')->disabled, 'and it is usable');

    InactiveAccounts::$isBackup = fn() => true;
    eq(0, InactiveAccounts::sweep($now + 400 * 86400), 'a CARP backup never disables anything');

    InactiveAccounts::$isBackup = fn() => false;
    LastLogin::touch(Tree::user($root, 'bob'), $now);
    eq($now - 89 * 86400 < LastLogin::of(Tree::user($root, 'bob')), true, 'a login moves the clock');
    $before = LastLogin::of(Tree::user($root, 'bob'));
    LastLogin::touch(Tree::user($root, 'bob'), $now + 600);
    eq($before, LastLogin::of(Tree::user($root, 'bob')), 'but not within the hour, so a login burst writes once');

    // A deleted account's record goes with it.
    unset($root->system->user[2]);
    InactiveAccounts::sweep($now + 60);
    falsy(array_key_exists('uuid-dan', json_decode((string)file_get_contents(LastLogin::$file), true)), 'the record of a deleted account is dropped');

    @unlink(LastLogin::$file);
    LastLogin::$file = $suiteFile;
    InactiveAccounts::$isBackup = null;
    AuditLog::$sink = null;
}
