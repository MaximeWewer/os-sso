<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Groups an account holds only for a while after a step-up login, and loses again.
 */

use OPNsense\SSO\AccountStamps;
use OPNsense\SSO\AuditLog;
use OPNsense\SSO\Elevation;
use OPNsense\SSO\GroupMapper;
use OPNsense\SSO\NormalizedIdentity;
use OPNsense\SSO\StepUp;
use OPNsense\SSO\Test\Tree;

function elevTree(string $adminsMembers = '', array $stamps = []): SimpleXMLElement
{
    return Tree::build(
        [['name' => 'alice', 'uid' => '2100', 'scrambled_password' => '1'] + $stamps],
        [
            ['name' => 'admins', 'gid' => '1999', 'priv' => ['page-all'], 'member' => $adminsMembers ?: null],
            ['name' => 'staff', 'gid' => '2001'],
        ]
    );
}

function elevIdentity(array $groups): NormalizedIdentity
{
    $id = new NormalizedIdentity('kc');
    $id->groups = $groups;
    return $id;
}

$map = ['idp-admins' => 'admins', 'idp-staff' => 'staff'];
$elevated = Elevation::groups('Admins');
$until = time() + 900;

T::group('Elevation: an ordinary login never grants an elevated group');

eq(['admins' => true], Elevation::groups(' Admins , '), 'the configured groups, lower-cased');
$root = elevTree();
$user = Tree::user($root, 'alice');
(new GroupMapper($map, false, $elevated))->sync($user, elevIdentity(['idp-admins', 'idp-staff']), []);
eq([], Tree::members($root, 'admins'), 'the elevated group is held back');
eq(['2100'], Tree::members($root, 'staff'), 'the others are granted as before');

T::group('Elevation: a step-up login grants it, until a set time');

$root = elevTree();
$user = Tree::user($root, 'alice');
truthy((new GroupMapper($map, false, $elevated, $until))->sync($user, elevIdentity(['idp-admins']), []), 'it is a change to save');
eq(['2100'], Tree::members($root, 'admins'), 'the group is granted');
eq(['admins' => $until], Elevation::live($user, time()), 'with its end recorded on the account');
(new GroupMapper($map, true, $elevated))->sync($user, elevIdentity(['idp-staff']), []);
eq(['2100'], Tree::members($root, 'admins'), 'an ordinary login meanwhile leaves it, even with strict sync');
eq(['admins' => $until], Elevation::live($user, time()), 'and its end');
falsy(str_contains(AccountStamps::value($user, 'sso_groups'), 'admins'), 'it is never in the strict-sync provenance');

$root = elevTree();
$user = Tree::user($root, 'alice');
(new GroupMapper([], false, $elevated, $until))->sync($user, elevIdentity(['admins']), []);
eq([], Tree::members($root, 'admins'), 'a step-up still refuses a privileged group matched 1:1 by name');

$root = elevTree('2100');
$user = Tree::user($root, 'alice');
(new GroupMapper($map, false, $elevated, $until))->sync($user, elevIdentity(['idp-admins']), []);
eq([], Elevation::live($user, time()), 'a membership the operator gave by hand gets no end');
(new GroupMapper($map, true, $elevated))->sync($user, elevIdentity([]), []);
eq(['2100'], Tree::members($root, 'admins'), 'and no login takes it');

$root = elevTree('2100', ['sso_groups' => 'admins']);
$user = Tree::user($root, 'alice');
(new GroupMapper($map, false, $elevated))->sync($user, elevIdentity(['idp-admins']), []);
eq([], Tree::members($root, 'admins'), 'one os-sso granted before the group was marked elevated goes at the next ordinary login');

// The same with strict sync off all along: an ordinary additive grant, and only then
// is the group marked elevated.
$root = elevTree();
$user = Tree::user($root, 'alice');
(new GroupMapper($map))->sync($user, elevIdentity(['idp-admins']), []);
eq(['2100'], Tree::members($root, 'admins'), 'granted by an ordinary login, before the group is elevated');
(new GroupMapper($map, false, $elevated))->sync($user, elevIdentity([]), []);
eq([], Tree::members($root, 'admins'), 'gone at the next ordinary login, even one that asserts no group');

$root = elevTree();
$user = Tree::user($root, 'alice');
(new GroupMapper($map))->sync($user, elevIdentity(['idp-admins']), []);
$end = time() + 60;
(new GroupMapper($map, false, $elevated, $end))->sync($user, elevIdentity(['idp-admins']), []);
eq(['admins' => $end], Elevation::live($user, time()), 'or an elevation with an end, at the next step-up');

// Its mapping removed since: the 1:1 gate refuses the step-up, which must not leave the
// earlier grant behind as if the operator had made it.
$root = elevTree('2100', ['sso_groups' => 'admins']);
$user = Tree::user($root, 'alice');
(new GroupMapper([], false, $elevated, $end))->sync($user, elevIdentity(['admins']), []);
eq([], Tree::members($root, 'admins'), 'a step-up the gate refuses takes the earlier grant away too');

T::group('Elevation: who sits in an elevated group without one');

$root = Tree::build(
    [
        ['name' => 'alice', 'uid' => '2100', 'sso_subject' => 'kc|a'],
        ['name' => 'bob', 'uid' => '2101', 'sso_subject' => 'kc|b', 'sso_elevated' => 'admins|' . $until],
        ['name' => 'carol', 'uid' => '2102'],
    ],
    [['name' => 'admins', 'gid' => '1999', 'member' => '0,2100,2101,2102'], ['name' => 'staff', 'gid' => '2001', 'member' => '2100']]
);
eq([], Elevation::standing(), 'no provider elevates anything: nobody to report');
$server = $root->system->addChild('authserver');
$server->addChild('type', 'oidc');
$server->addChild('name', 'kc');
$server->addChild('sso_elevated_groups', 'Admins');
eq([['group' => 'admins', 'accounts' => ['alice']]], Elevation::standing(), 'the SSO account, not the elevated one nor the local one');

T::group('Elevation: a group elevated on one provider is elevated for all');

$twoProviders = function (string $members = '', array $stamps = []): SimpleXMLElement {
    $root = elevTree($members, $stamps);
    $server = $root->system->addChild('authserver');
    $server->addChild('type', 'oidc');
    $server->addChild('name', 'kc');
    $server->addChild('sso_elevated_groups', 'Admins');
    return $root;
};
$other = new stdClass(); // maps the same group and says nothing about a step-up
$other->ssoGroupMap = 'idp-admins:admins,idp-staff:staff';
$root = $twoProviders();
$user = Tree::user($root, 'alice');
StepUp::mapper($other, false, time())->sync($user, elevIdentity(['idp-admins', 'idp-staff']), []);
eq([[], ['2100']], [Tree::members($root, 'admins'), Tree::members($root, 'staff')], 'the second provider does not grant it for good');
$other->ssoElevatedGroups = 'staff';
StepUp::mapper($other, true, time())->sync($user, elevIdentity(['idp-admins']), []);
eq([], Tree::members($root, 'admins'), 'nor by a step-up of its own, which is into other groups');
$root = $twoProviders('2100', ['sso_groups' => 'admins']);
StepUp::mapper($other, false, time())->sync(Tree::user($root, 'alice'), elevIdentity(['idp-admins']), []);
eq([], Tree::members($root, 'admins'), 'and it takes back what it had granted');
$root = $twoProviders('2100', ['sso_elevated' => 'admins|' . $until]);
StepUp::mapper($other, false, time())->sync(Tree::user($root, 'alice'), elevIdentity([]), []);
eq(['2100'], Tree::members($root, 'admins'), 'but leaves an elevation that is running');

$root = $twoProviders('', ['scim_ref' => 'kc|a']);
$root->system->authserver->sso_elevated_groups = 'staff';
$scim = new \OPNsense\SSO\Scim\ScimGroups('kc', 'https://fw/api/sso/scim');
throws(
    fn() => $scim->patch('2001', [['op' => 'add', 'path' => 'members', 'value' => [['value' => '2100']]]]),
    'step-up',
    'and a directory does not fill it over SCIM, ACL-bearing or not'
);

T::group('Elevation: the sweeper ends it');

$lines = [];
AuditLog::$sink = function (int $priority, string $line) use (&$lines) {
    $lines[] = $line;
};
$root = elevTree();
$user = Tree::user($root, 'alice');
(new GroupMapper($map, false, $elevated, time() + 60))->sync($user, elevIdentity(['idp-admins']), []);
eq(0, Elevation::expire(), 'not before its end');
eq(['2100'], Tree::members($root, 'admins'), 'still elevated');
$locked = \OPNsense\Core\Config::$lockedSaves;
eq(1, Elevation::expire(time() + 61), 'ended once it has passed');
eq($locked + 1, \OPNsense\Core\Config::$lockedSaves, 'written while core\'s config lock is held');
$root = \OPNsense\Core\Config::getInstance()->object();
eq([], Tree::members($root, 'admins'), 'out of the group');
eq([], Elevation::live(Tree::user($root, 'alice'), 0), 'off the record');
truthy(str_contains(implode("\n", $lines), 'event=elevation_ended user=alice group=admins cause=expired'), 'and in the audit log');

T::group('Elevation: a login ends one the sweeper has not got to yet');

$lines = [];
$root = elevTree('2100', ['sso_elevated' => 'admins|' . (time() - 5)]);
$user = Tree::user($root, 'alice');
truthy((new GroupMapper())->sync($user, elevIdentity([]), []), 'a change to save, whatever the provider elevates');
eq([], Tree::members($root, 'admins'), 'out of the group');
eq([], Elevation::live($user, 0), 'off the record');
truthy(str_contains(implode("\n", $lines), 'event=elevation_ended user=alice group=admins cause=expired'), 'and in the audit log');

$end = time() + 60;
$root = elevTree('2100', ['sso_elevated' => 'admins|' . (time() - 5)]);
$user = Tree::user($root, 'alice');
(new GroupMapper($map, false, $elevated, $end))->sync($user, elevIdentity(['idp-admins']), []);
eq(['2100'], Tree::members($root, 'admins'), 'a step-up right after one ended elevates again');
eq(['admins' => $end], Elevation::live($user, time()), 'until its own end');
AuditLog::$sink = null;

T::group('StepUp: what a step-up login asks for, and who it elevates');


$server = new stdClass();
$server->ssoElevatedGroups = 'admins';
$server->ssoElevationMinutes = 0;
$server->ssoStepupAcr = ['mfa'];
$server->ssoGroupMap = 'idp-admins:admins';
$server->ssoGroupSync = false;
eq(['required_acr' => ['mfa'], 'max_age' => 300, 'force_authn' => true], StepUp::protocolOverrides($server), 'the step-up context, and a fresh authentication');
$server->ssoStepupAcr = [];
eq(['max_age' => 300, 'force_authn' => true], StepUp::protocolOverrides($server), 'no step-up context: the provider\'s own, and still a fresh authentication');
eq(1000 + 15 * 60, StepUp::until($server, 1000), 'fifteen minutes when the provider says nothing');
nothrow(fn() => StepUp::assertAllowed($server, '', ''), 'a WebGUI step-up on a provider with elevated groups');
throws(fn() => StepUp::assertAllowed($server, 'abc', ''), 'WebGUI only', 'never for the VPN');
throws(fn() => StepUp::assertAllowed($server, '', '1'), 'WebGUI only', 'nor the portal');
$plain = new stdClass();
throws(fn() => StepUp::assertAllowed($plain, '', ''), 'no elevated groups', 'nor on a provider with nothing to elevate into');
throws(fn() => StepUp::assertSameAccount('alice', 'bob'), "started by 'alice'", 'another account than the one that asked is refused');
nothrow(fn() => StepUp::assertSameAccount('', 'bob'), 'a step-up from the login page elevates whoever signs in');

$root = elevTree();
$user = Tree::user($root, 'alice');
StepUp::mapper($server, true, time(), 'bob')->sync($user, elevIdentity(['idp-admins']), []);
eq([], Tree::members($root, 'admins'), 'and the mapper elevates no account but the one that started it');
StepUp::mapper($server, true, time(), 'alice')->sync($user, elevIdentity(['idp-admins']), []);
eq(['2100'], Tree::members($root, 'admins'), 'which it does');
