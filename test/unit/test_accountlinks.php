<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * An administrator links an account to an IdP identity: the binding a login would have
 * refused to make on a username match, made on the operator's word instead.
 */

use OPNsense\SSO\AccountLinks;
use OPNsense\SSO\AuditLog;
use OPNsense\SSO\GroupMapper;
use OPNsense\SSO\IdentityMapper;
use OPNsense\SSO\LocalAccountWriter;
use OPNsense\SSO\NormalizedIdentity;
use OPNsense\SSO\Test\Tree;

if (!stateDirUsable()) {
    T::skip('account links', 'state directory unavailable (ConfigLock)');
    return;
}

function linksTree(): \SimpleXMLElement
{
    $root = Tree::build([
        // kctest: an administrator the OIDC provider already holds.
        ['name' => 'kctest', 'uid' => '2000', 'scrambled_password' => '1', 'sso_owned' => '1', 'sso_subject' => 'kc|sub-kc'],
        ['name' => 'bob', 'uid' => '2001', 'scrambled_password' => '1', 'sso_owned' => '1', 'sso_subject' => 'kc-saml|bob-nameid'],
        ['name' => 'shared1', 'uid' => '2002', 'scrambled_password' => '1'],
        ['name' => 'shared2', 'uid' => '2002', 'scrambled_password' => '1'],
    ], [['name' => 'admins', 'gid' => '1999', 'member' => '2000', 'priv' => 'page-all']]);
    foreach (['kc' => 'oidc', 'kc-saml' => 'saml', 'ldap' => 'ldap'] as $name => $type) {
        $server = $root->system->addChild('authserver');
        $server->addChild('name', $name);
        $server->addChild('type', $type);
    }
    return $root;
}

function samlLogin(string $username, string $subject): string
{
    $id = new NormalizedIdentity('kc-saml');
    $id->subject = $subject;
    $id->username = $username;
    return (new IdentityMapper(new GroupMapper([], false)))->resolve($id, false, []);
}

T::group('AccountLinks: the operator links what a login may not');

linksTree();
throws(fn() => samlLogin('kctest', 'kctest-nameid'), 'privileged and claimed', 'the SAML provider may not join an admin the OIDC one holds');

$audit = [];
AuditLog::$sink = function (int $p, string $line) use (&$audit) {
    $audit[] = $line;
};
$links = new AccountLinks();
truthy($links->link('kctest', 'kc-saml', 'kctest-nameid', 'root'), 'an administrator links it');
eq('kctest', samlLogin('kctest', 'kctest-nameid'), 'and that identity now logs in, found by its binding');
eq('kctest', samlLogin('someone-else', 'kctest-nameid'), 'whatever username it asserts');
truthy(str_contains($audit[0] ?? '', 'event=account_linked user=kctest provider=kc-saml subject=kctest-nameid by=root'), 'the link is in the audit log');
falsy($links->link('kctest', 'kc-saml', 'kctest-nameid', 'root'), 'linking it again changes nothing');

T::group('AccountLinks: what it refuses');

throws(fn() => $links->link('bob', 'kc-saml', 'kctest-nameid', 'root'), "already linked to 'kctest'", 'an identity another account holds');
throws(fn() => $links->link('nobody', 'kc-saml', 'x', 'root'), 'no local account', 'an account that does not exist');
throws(fn() => $links->link('bob', 'ldap', 'x', 'root'), 'not an SSO authentication server', 'a provider that is not SSO');
throws(fn() => $links->link('bob', 'kc-saml', ' ', 'root'), 'subject identifier is required', 'an empty subject');
throws(fn() => $links->link('bob', 'kc-saml', "x\ny", 'root'), 'control characters', 'a subject a login could never assert');
throws(fn() => $links->link('shared1', 'kc-saml', 'x', 'root'), 'shares uid', 'an account sharing its uid');

T::group('AccountLinks: replacing and removing a link');

truthy($links->link('bob', 'kc-saml', 'bob-new', 'root'), 'a new subject replaces the provider\'s old one');
$accounts = new LocalAccountWriter();
eq(['kc-saml|bob-new'], $accounts->subjectBindings($accounts->findByName('bob')), 'only the new one is left');
truthy($links->unlink('bob', 'kc-saml', 'root'), 'the link is removed');
eq([], $accounts->subjectBindings($accounts->findByName('bob')), 'and nothing binds the account any more');
falsy($links->unlink('bob', 'kc-saml', 'root'), 'removing it twice reports nothing done');
eq(
    [['user' => 'kctest', 'uid' => '2000', 'provider' => 'kc', 'subject' => 'sub-kc', 'privileged' => true, 'disabled' => false],
     ['user' => 'kctest', 'uid' => '2000', 'provider' => 'kc-saml', 'subject' => 'kctest-nameid', 'privileged' => true, 'disabled' => false]],
    array_map(fn($row) => array_diff_key($row, ['last_login' => 0]), $links->all()),
    'the list shows every link with what it reaches'
);
AuditLog::$sink = null;
