<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The provider's own door (required groups), what refusing someone there does to their
 * account, and which Host the URLs handed to an IdP may be built from.
 */

use OPNsense\SSO\AccessPolicy;
use OPNsense\SSO\AccountStamps;
use OPNsense\SSO\Deprovisioner;
use OPNsense\SSO\NormalizedIdentity;
use OPNsense\SSO\SiteUrl;
use OPNsense\SSO\Test\Tree;

function policyIdentity(array $groups, string $subject = 'sub-a', string $username = 'alice'): NormalizedIdentity
{
    $id = new NormalizedIdentity('kc');
    $id->authServer = 'kc';
    $id->subject = $subject;
    $id->username = $username;
    $id->groups = $groups;
    return $id;
}

T::group('AccessPolicy: required groups');

nothrow(fn() => AccessPolicy::assert([], policyIdentity([])), 'no required group lets everyone in');
nothrow(fn() => AccessPolicy::assert(['', ' '], policyIdentity([])), 'blank entries are no requirement either');
nothrow(fn() => AccessPolicy::assert(['Firewall-Admins'], policyIdentity([' firewall-admins '])), 'matched case-insensitively, trimmed');
nothrow(fn() => AccessPolicy::assert(['a', 'b'], policyIdentity(['b'])), 'any one of them is enough');
throws(fn() => AccessPolicy::assert(['a'], policyIdentity(['ab', 'staff'])), 'none of the groups required', 'no partial match');
throws(fn() => AccessPolicy::assert(['a'], policyIdentity([], 'sub-x', "eve\nil")), "'eveil'", 'the refusal names the user, control characters dropped');

T::group('Deprovisioner: a refusal disables only what os-sso owns, never a privileged account');

if (!stateDirUsable()) {
    T::skip('the group', 'needs a writable /var/db/os-sso for the config lock');
} else {
    $root = Tree::build(
        [
            ['name' => 'alice', 'uid' => '2200', 'scrambled_password' => '1', 'sso_owned' => '1', 'sso_subject' => 'kc|sub-a'],
            ['name' => 'boss', 'uid' => '2201', 'scrambled_password' => '1', 'sso_owned' => '1', 'sso_subject' => 'kc|sub-b'],
            ['name' => 'carol', 'uid' => '2202', 'password' => '$2y$10$abcdefghijklmnopqrstuv', 'sso_subject' => 'kc|sub-c'],
        ],
        [['name' => 'admins', 'gid' => '1999', 'member' => '2201']]
    );
    $unknown = policyIdentity([]);
    $unknown->groupsUnknown = true;
    throws(fn() => AccessPolicy::assert(['vpn'], $unknown, true), 'could not give the groups', 'groups the IdP could not give: the login is refused');
    eq('', (string)Tree::user($root, 'alice')->disabled, 'but the account is left alone');
    nothrow(fn() => AccessPolicy::assert([], $unknown, true), 'and a provider that requires none lets it in');
    throws(fn() => AccessPolicy::assert(['vpn'], policyIdentity(['staff']), true), 'none of the groups required', 'the login is refused');
    eq('1', (string)Tree::user($root, 'alice')->disabled, 'and the account it maps to is disabled');
    truthy(Deprovisioner::isDeprovisioned(Tree::user($root, 'alice')), 'marked as disabled by os-sso, so it can come back');
    foreach (['kc', 'local-saml'] as $provider) {
        \OPNsense\SSO\SessionRegistry::recordGrant(['kind' => 'vpn', 'username' => 'boss', 'provider' => $provider, 'sub' => 'x', 'vpn_cn' => 'boss']);
    }
    falsy(Deprovisioner::disableFor(policyIdentity([], 'sub-b', 'boss')), 'a member of admins is never disabled');
    eq(['local-saml'], array_column(\OPNsense\SSO\SessionRegistry::listActive(), 'provider'), 'but what the refusing provider opened on it ends, and only that');
    \OPNsense\SSO\SessionRegistry::destroyAll();
    eq('', (string)Tree::user($root, 'boss')->disabled, 'and stays enabled');
    falsy(Deprovisioner::disableFor(policyIdentity([], 'sub-c', 'carol')), 'nor one with a local password of its own');
    falsy(Deprovisioner::disableFor(policyIdentity([], '', 'alice')), 'and nothing happens without a subject to match on');
}

T::group('SiteUrl: the Host a URL may be built from');

Tree::build();
$system = \OPNsense\Core\Config::getInstance()->object()->system;
$system->addChild('hostname', 'fw');
$system->addChild('domain', 'example.org');
$system->addChild('webgui')->addChild('althostnames', 'vpn.example.org admin.example.org');
$savedServer = $_SERVER;
$_SERVER['SERVER_ADDR'] = '192.0.2.1';

truthy(SiteUrl::isOwnHost('fw'), 'the bare hostname');
truthy(SiteUrl::isOwnHost('FW.example.org'), 'the FQDN, whatever the case');
truthy(SiteUrl::isOwnHost('admin.example.org'), 'an alternate hostname');
truthy(SiteUrl::isOwnHost('192.0.2.1'), 'the address the request landed on');
falsy(SiteUrl::isOwnHost('evil.example'), 'not any other name');
falsy(SiteUrl::isOwnHost(''), 'nor nothing');

$_SERVER['HTTP_HOST'] = 'vpn.example.org:8443';
eq('https://vpn.example.org:8443', SiteUrl::detect(), 'a known Host is used, port included');
$_SERVER['HTTP_HOST'] = 'evil.example';
$_SERVER['SERVER_NAME'] = 'evil.example';
eq('https://fw.example.org', SiteUrl::detect(), 'an unknown one is replaced by the firewall\'s own name, never SERVER_NAME');
$_SERVER['HTTP_HOST'] = 'fw.example.org/evil';
eq('https://fw.example.org', SiteUrl::detect(), 'and so is a malformed one');
eq('https://sso.example.org', SiteUrl::forProvider((object)['ssoBaseUrl' => 'https://sso.example.org/']), 'a configured Base URL wins');
eq('https://fw.example.org', SiteUrl::forProvider((object)['ssoBaseUrl' => 'http://sso.example.org']), 'unless it is not https');
$_SERVER = $savedServer;
