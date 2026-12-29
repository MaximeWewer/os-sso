<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * SCIM is an unauthenticated-by-the-WebGUI, write-capable API into the firewall's
 * account database. What it refuses matters more than what it does.
 */

use OPNsense\SSO\AccountStamps;
use OPNsense\Core\Backend;
use OPNsense\SSO\Scim\ScimGroups;
use OPNsense\SSO\Scim\ScimUsers;
use OPNsense\SSO\Test\Tree;

if (!stateDirUsable()) {
    T::group('SCIM');
    T::skip('the whole group', 'needs a writable /var/db/os-sso for the config lock');
    return;
}

$base = 'https://fw.example/api/sso/scim';
$users = fn(string $provider = 'kc') => new ScimUsers($provider, $base);
$groups = fn(string $provider = 'kc') => new ScimGroups($provider, $base);

T::group('ScimUsers: only accounts os-sso owns are visible');

// uids run sequentially from nextuid, so an unfiltered lookup by id is an enumeration of
// every local account on the box -- root included.
$root = Tree::build([
    ['name' => 'root', 'uid' => '0', 'scope' => 'system'],
    ['name' => 'human', 'uid' => '2100', 'password' => '$2y$10$abcdefghijklmnopqrstuv'],
    ['name' => 'ldapish', 'uid' => '2101', 'scrambled_password' => '1'],
    ['name' => 'ours', 'uid' => '2102', 'scrambled_password' => '1', 'scim_ref' => 'kc|ext-1'],
]);

throws(fn() => $users()->get('0'), 'not found', 'root is not readable');
throws(fn() => $users()->get('2100'), 'not found', 'a password account is not readable');
throws(fn() => $users()->get('2101'), 'not found', 'a merely passwordless account is not readable');
throws(fn() => $users()->get('9999'), 'not found', 'an unknown id is not found');
$res = nothrow(fn() => $users()->get('2102'), 'our own account is readable');
eq('ours', $res['userName'] ?? null, 'and carries the userName');
eq('ext-1', $res['externalId'] ?? null, 'and the externalId, stripped of the provider prefix');
eq($base . '/Users/2102', $res['meta']['location'] ?? null, 'and a usable location');
eq(true, $res['active'] ?? null, 'and its active state');

$list = $users()->search('', 1, 100);
eq(1, $list['totalResults'], 'search only lists accounts we own');

// The bearer token selects one provider. An account managed by os-sso is not enough:
// it must also carry a durable binding for this provider.
$root = Tree::build([
    ['name' => 'kc-user', 'uid' => '2100', 'scrambled_password' => '1', 'scim_ref' => 'kc|ext-kc'],
    ['name' => 'other-user', 'uid' => '2101', 'scrambled_password' => '1', 'scim_ref' => 'other|ext-other'],
    ['name' => 'unbound', 'uid' => '2102', 'scrambled_password' => '1', 'sso_owned' => '1'],
]);
eq(1, $users('kc')->search('', 1, 100)['totalResults'], 'provider kc only lists its account');
eq(1, $users('other')->search('', 1, 100)['totalResults'], 'provider other only lists its account');
throws(fn() => $users('kc')->get('2101'), 'not found', 'provider kc cannot read provider other');
throws(fn() => $users('other')->get('2100'), 'not found', 'provider other cannot read provider kc');
throws(fn() => $users('kc')->get('2102'), 'not found', 'an unbound owned account fails closed');

$root = Tree::build([
    ['name' => 'root', 'uid' => '0', 'scope' => 'system'],
    ['name' => 'human', 'uid' => '2100', 'password' => '$2y$10$abcdefghijklmnopqrstuv'],
    ['name' => 'ldapish', 'uid' => '2101', 'scrambled_password' => '1'],
    ['name' => 'ours', 'uid' => '2102', 'scrambled_password' => '1', 'scim_ref' => 'kc|ext-1'],
]);

T::group('ScimUsers: filters');

eq(1, $users()->search('userName eq "ours"', 1, 100)['totalResults'], 'filter on userName');
eq(0, $users()->search('userName eq "human"', 1, 100)['totalResults'], 'a filter cannot reach an unowned account');
eq(1, $users()->search('externalId eq "ext-1"', 1, 100)['totalResults'], 'filter on externalId');
eq(1, $users()->search('id eq "2102"', 1, 100)['totalResults'], 'filter on id');
eq(1, $users()->search('userName eq "ours" and active eq "true"', 1, 100)['totalResults'],
    'two terms joined by and');
eq(1, $users()->search('userName eq "nobody" or externalId eq "ext-1"', 1, 100)['totalResults'],
    'two terms joined by or');
throws(fn() => $users()->search('userName co "ou"', 1, 100), 'only the "eq" operator', 'a co filter is refused');
throws(fn() => $users()->search('userType eq "x"', 1, 100), 'not supported', 'an unindexed attribute is refused');

// count=0 is how a client sizes a sync before walking it.
$probe = $users()->search('', 1, 0);
eq(0, $probe['itemsPerPage'], 'count=0 returns no resources');
eq(1, $probe['totalResults'], 'count=0 still reports the total');

T::group('ScimUsers: what a directory may not write');

$root = Tree::build([
    ['name' => 'boss', 'uid' => '2100', 'scrambled_password' => '1', 'scim_ref' => 'kc|ext-boss'],
    ['name' => 'human', 'uid' => '2101', 'password' => '$2y$10$abcdefghijklmnopqrstuv'],
    ['name' => 'theirs', 'uid' => '2102', 'scrambled_password' => '1', 'scim_ref' => 'other|ext-x'],
    ['name' => 'loggedin', 'uid' => '2103', 'scrambled_password' => '1', 'sso_subject' => 'other|sub-y'],
    // Privileges granted on the account rather than through admins: deactivating this
    // one over SCIM would lock the firewall's administrator out.
    ['name' => 'directadmin', 'uid' => '2104', 'scrambled_password' => '1',
     'scim_ref' => 'kc|ext-direct', 'priv' => ['page-all']],
], [
    ['name' => 'admins', 'gid' => '1999', 'member' => '2100'],
]);

$open = function (): void {
    foreach (['kc', 'other'] as $provider) {
        \OPNsense\SSO\SessionRegistry::recordGrant(['kind' => 'vpn', 'username' => 'boss', 'provider' => $provider, 'sub' => 'x', 'vpn_cn' => 'boss']);
    }
};
$left = function (): array {
    $providers = array_column(\OPNsense\SSO\SessionRegistry::listActive(), 'provider');
    sort($providers);
    \OPNsense\SSO\SessionRegistry::destroyAll();
    return $providers;
};
$open();
throws(fn() => $users()->deactivate('2100'), 'privileged', 'a privileged account is never deactivated');
eq(['other'], $left(), 'but what this provider opened on it ends');
foreach ([['op' => 'replace', 'path' => 'active', 'value' => 'False'], ['op' => 'Replace', 'value' => ['active' => false]], ['op' => 'remove', 'path' => 'active']] as $op) {
    $open();
    throws(fn() => $users()->patch('2100', [$op]), 'privileged', 'nor by PATCH ' . json_encode($op));
    eq(['other'], $left(), 'with the same effect on its sessions');
}
$open();
throws(fn() => $users()->patch('2100', [['op' => 'replace', 'path' => 'displayName', 'value' => 'x']]), 'privileged', 'any other write is refused');
eq(['kc', 'other'], $left(), 'and ends nothing');
throws(fn() => $users()->replace('2100', ['userName' => 'boss']), 'privileged', 'nor replaced');
throws(fn() => $users()->deactivate('2104'), 'privileged', 'an account carrying page-all of its own either');
throws(fn() => $users()->get('2101'), 'not found', 'a password account is not even addressable');

// Cross-provider: enabling SCIM on one authentication server must not hand it another's
// accounts. Both bindings answer the question, scim_ref and sso_subject alike.
throws(fn() => $users()->deactivate('2102'), 'not found', 'another SCIM provider\'s account is not addressable');
throws(fn() => $users()->deactivate('2103'), 'not found', 'another provider\'s login account is not addressable');
nothrow(fn() => $users('other')->deactivate('2102'), 'its own provider may deactivate it');
eq('1', (string)Tree::user($root, 'theirs')->disabled, 'and it is disabled, not removed');

T::group('ScimUsers: create adopts or creates');

$root = Tree::build([
    ['name' => 'preexisting', 'uid' => '2100', 'scrambled_password' => '1'],
    ['name' => 'human', 'uid' => '2101', 'password' => '$2y$10$abcdefghijklmnopqrstuv'],
    ['name' => 'pre-no-id', 'uid' => '2102', 'scrambled_password' => '1'],
]);

// createdNew() reports on the last create() of THIS instance, which is how the
// controller uses it -- so hold one, the way it does.
$writer = $users();
$made = $writer->create(['userName' => 'fresh', 'externalId' => 'ext-fresh', 'active' => true]);
truthy($writer->createdNew(), 'a genuinely new account reports created');
eq('fresh', $made['userName'], 'the resource comes back');
truthy(Tree::user($root, 'fresh') !== null, 'and the account is in config.xml');
eq('kc', AccountStamps::value(Tree::user($root, 'fresh'), 'scim_provider'), 'and records the provider independently');

$writer->create(['userName' => 'preexisting', 'externalId' => 'ext-pre']);
falsy($writer->createdNew(), 'adopting an existing account does not report created');
eq('kc|ext-pre', AccountStamps::value(Tree::user($root, 'preexisting'), 'scim_ref'), 'the adopted account is stamped');
eq('kc', AccountStamps::value(Tree::user($root, 'preexisting'), 'scim_provider'), 'the adopted account records its provider');

$users()->create(['userName' => 'pre-no-id']);
eq('kc', AccountStamps::value(Tree::user($root, 'pre-no-id'), 'scim_provider'), 'adoption without externalId records its provider');
eq('pre-no-id', $users()->get('2102')['userName'], 'and the adopted account remains addressable');

$withoutExternalId = $users()->create(['userName' => 'without-external-id']);
eq('without-external-id', $withoutExternalId['userName'], 'externalId remains optional');
eq('kc', AccountStamps::value(Tree::user($root, 'without-external-id'), 'scim_provider'), 'provider ownership is still durable');
eq(4, $users()->search('', 1, 100)['totalResults'], 'accounts without externalId remain discoverable');

throws(
    fn() => $users()->create(['userName' => 'another', 'externalId' => 'ext-fresh']),
    'already exists',
    'a repeated externalId is a conflict'
);
throws(fn() => $users()->create(['userName' => 'human']), 'own password', 'a password account is not adopted');
throws(fn() => $users()->create(['userName' => '']), 'userName is required', 'userName is required');
throws(fn() => $users()->create(['userName' => 'bad/name']), 'not a valid local', 'the username is validated');
$status = function (callable $call): int {
    try {
        $call();
    } catch (\OPNsense\SSO\Scim\ScimError $e) {
        return $e->status();
    }
    return 0;
};
eq(400, $status(fn() => $users()->create(['userName' => 'bad/name'])), 'and refused with a status a directory does not retry');
eq(400, $status(fn() => $users()->patch('2100', [['op' => 'replace', 'path' => 'userName', 'value' => 'bad/name']])), 'on a rename too');
eq(409, $status(fn() => $users()->create(['userName' => 'daemon'])), 'a system account name is a conflict');
eq('eve@corp.example', $users()->create(['userName' => 'eve@corp.example'])['userName'], 'an email address is a username');

// Re-creating a user is how several directories reactivate one they deactivated, so a
// POST that adopts an account has to apply "active" like any other statement of the
// resource -- otherwise the client gets a 200 for an account that stays disabled.
$root = Tree::build([
    ['name' => 'back', 'uid' => '2100', 'scrambled_password' => '1', 'scim_ref' => 'kc|ext-back', 'disabled' => '1',
     'scim_disabled' => '1'],
    ['name' => 'gone', 'uid' => '2101', 'scrambled_password' => '1', 'scim_ref' => 'kc|ext-gone'],
]);
$resource = $users()->create(['userName' => 'back', 'active' => true]);
eq('0', (string)Tree::user($root, 'back')->disabled, 'adopting with active=true re-enables the account');
truthy($resource['active'], 'and the resource says so');
$users()->create(['userName' => 'gone', 'active' => false]);
eq('1', (string)Tree::user($root, 'gone')->disabled, 'adopting with active=false disables it');

T::group('ScimUsers: an administrator\'s own disable is not the directory\'s to undo');

$root = Tree::build([
    ['name' => 'frozen', 'uid' => '2100', 'scrambled_password' => '1', 'scim_ref' => 'kc|ext-frozen', 'disabled' => '1'],
    ['name' => 'leaver', 'uid' => '2101', 'scrambled_password' => '1', 'disabled' => '1'],
    ['name' => 'paused', 'uid' => '2102', 'scrambled_password' => '1', 'scim_ref' => 'kc|ext-paused'],
]);
throws(fn() => $users()->replace('2100', ['userName' => 'frozen', 'active' => true]), 'disabled by an administrator',
    'a PUT does not re-enable an account the administrator disabled');
throws(fn() => $users()->patch('2100', [['op' => 'replace', 'path' => 'active', 'value' => true]]),
    'disabled by an administrator', 'nor does a PATCH');
$users()->replace('2100', ['userName' => 'frozen', 'displayName' => 'Still frozen']);
eq('1', (string)Tree::user($root, 'frozen')->disabled, 'a PUT that does not mention active leaves it alone');
throws(fn() => $users()->create(['userName' => 'leaver']), 'disabled local account',
    'a disabled local account is not adopted');

$users()->patch('2102', [['op' => 'replace', 'path' => 'active', 'value' => false]]);
eq('1', (string)Tree::user($root, 'paused')->disabled, 'the directory deactivates its own account');
$users()->patch('2102', [['op' => 'replace', 'path' => 'active', 'value' => true]]);
eq('0', (string)Tree::user($root, 'paused')->disabled, 'and may reactivate what it deactivated');
eq('', \OPNsense\SSO\AccountStamps::value(Tree::user($root, 'paused'), 'scim_disabled'), 'the mark goes with it');

$root = Tree::build([
    ['name' => 'old', 'uid' => '2100', 'scrambled_password' => '1', 'scim_ref' => 'kc|ext-old', 'disabled' => '1'],
    ['name' => 'local', 'uid' => '2101', 'scrambled_password' => '1', 'disabled' => '1'],
]);
eq(1, OPNsense\SSO\Scim\ScimUsers::stampLegacyDisables(), 'the upgrade marks the disables SCIM made before');
$users()->patch('2100', [['op' => 'replace', 'path' => 'active', 'value' => true]]);
eq('0', (string)Tree::user($root, 'old')->disabled, 'so the directory can still reactivate them');
eq('', \OPNsense\SSO\AccountStamps::value(Tree::user($root, 'local'), 'scim_disabled'), 'an account it never provisioned is not marked');

T::group('ScimUsers: patch');

$root = Tree::build([
    ['name' => 'alice', 'uid' => '2100', 'scrambled_password' => '1', 'scim_ref' => 'kc|ext-a'],
    ['name' => 'taken', 'uid' => '2101', 'scrambled_password' => '1', 'scim_ref' => 'kc|ext-t'],
]);

$users()->patch('2100', [['op' => 'replace', 'path' => 'active', 'value' => false]]);
eq('1', (string)Tree::user($root, 'alice')->disabled, 'active=false disables the account');
$users()->patch('2100', [['op' => 'replace', 'path' => 'active', 'value' => true]]);
eq('0', (string)Tree::user($root, 'alice')->disabled, 'active=true enables it again');
$users()->patch('2100', [['op' => 'remove', 'path' => 'active']]);
eq('1', (string)Tree::user($root, 'alice')->disabled, 'removing active disables it');

$users()->patch('2100', [['op' => 'replace', 'path' => 'displayName', 'value' => 'Alice A']]);
eq('Alice A', (string)Tree::user($root, 'alice')->descr, 'displayName lands on descr');
$users()->patch('2100', [['op' => 'replace', 'path' => 'emails', 'value' => 'a@example.com']]);
eq('a@example.com', (string)Tree::user($root, 'alice')->email, 'emails lands on email');
$users()->patch('2100', [['op' => 'replace', 'path' => 'userName', 'value' => 'alice.renamed']]);
eq('alice.renamed', (string)Tree::user($root, 'alice.renamed')->name, 'userName renames the account');
// A rename has to be reconciled, not just announced: core's sync is what drops the local
// entry the old name left behind. An ordinary edit stays on the cheaper notification.
eq(
    ['auth sync user', ['alice.renamed']],
    Backend::$calls[count(Backend::$calls) - 1],
    'and the rename is synced rather than merely announced'
);
$users()->patch('2100', [['op' => 'replace', 'path' => 'displayName', 'value' => 'Alice B']]);
eq(
    ['auth user changed', ['alice.renamed']],
    Backend::$calls[count(Backend::$calls) - 1],
    'while an ordinary edit only announces the change'
);
throws(
    fn() => $users()->patch('2101', [['op' => 'replace', 'path' => 'userName', 'value' => 'alice.renamed']]),
    'already exists',
    'a rename onto an existing name is a conflict'
);
// A no-op patch must not churn config.xml.
$before = \OPNsense\Core\Config::$saves;
$users()->patch('2100', [['op' => 'replace', 'path' => 'displayName', 'value' => 'Alice B']]);
eq($before, \OPNsense\Core\Config::$saves, 'an unchanged patch does not save config.xml');

T::group('ScimUsers: replace');

$root = Tree::build([
    ['name' => 'bob', 'uid' => '2100', 'scrambled_password' => '1', 'scim_ref' => 'kc|ext-b'],
    ['name' => 'occupied', 'uid' => '2101', 'scrambled_password' => '1', 'scim_ref' => 'kc|ext-o'],
]);

// PUT states the whole resource. A userName it no longer agrees with is a rename, not a
// field to drop on the floor -- the login path falls back to the username when the
// subject does not match, so the two sides disagreeing about it is not cosmetic.
$put = $users()->replace('2100', ['userName' => 'bob.renamed', 'displayName' => 'Bob B', 'active' => true]);
eq('bob.renamed', $put['userName'], 'a PUT with a new userName renames the account');
eq('bob.renamed', (string)Tree::user($root, 'bob.renamed')->name, 'and config.xml follows');
eq('Bob B', (string)Tree::user($root, 'bob.renamed')->descr, 'the other attributes land too');
eq(
    ['auth sync user', ['bob.renamed']],
    Backend::$calls[count(Backend::$calls) - 1],
    'and it is synced like any rename'
);
throws(
    fn() => $users()->replace('2100', ['userName' => 'occupied']),
    'already exists',
    'a PUT cannot rename onto an existing account either'
);

T::group('ScimGroups: membership only, and only ours');

$root = Tree::build([
    ['name' => 'ours', 'uid' => '2100', 'scrambled_password' => '1', 'scim_ref' => 'kc|e1'],
    ['name' => 'alsoours', 'uid' => '2101', 'scrambled_password' => '1', 'scim_ref' => 'kc|e2'],
    ['name' => 'handmade', 'uid' => '2102', 'password' => '$2y$10$abcdefghijklmnopqrstuv'],
    ['name' => 'theirs', 'uid' => '2103', 'scrambled_password' => '1', 'scim_ref' => 'other|e3'],
], [
    ['name' => 'admins', 'gid' => '1999', 'member' => '2102'],
    ['name' => 'shellers', 'gid' => '2001', 'priv' => ['user-shell-access']],
    ['name' => 'staff', 'gid' => '2002', 'member' => '2102'],
    ['name' => 'dashboard', 'gid' => '2003', 'priv' => ['page-dashboard-all']],
]);

throws(fn() => $groups()->patch('1999', []), 'ACL privileges', 'admins takes no membership');
throws(fn() => $groups()->patch('2001', []), 'ACL privileges', 'nor does a shell-access group');
throws(fn() => $groups()->patch('2003', []), 'ACL privileges', 'nor does any other ACL-bearing group');
throws(fn() => $groups()->get('9999'), 'not found', 'an unknown group is not found');

// A directory may only move the accounts it provisioned. Adding an arbitrary local
// account would hand it whatever the group grants; removing one would strip the
// operator's own hand-assigned member.
$groups()->patch('2002', [['op' => 'add', 'path' => 'members', 'value' => [['value' => '2100']]]]);
eq(['2102', '2100'], Tree::members($root, 'staff'), 'our account is added, the hand-assigned one kept');
$groups()->patch('2002', [['op' => 'add', 'path' => 'members', 'value' => [['value' => '9999']]]]);
eq(['2102', '2100'], Tree::members($root, 'staff'), 'an unknown uid is not added');
$groups()->patch('2002', [['op' => 'remove', 'path' => 'members[value eq "2102"]']]);
eq(['2102', '2100'], Tree::members($root, 'staff'), 'a hand-assigned member cannot be removed');
$groups()->patch('2002', [['op' => 'remove', 'path' => 'members[value eq "2100"]']]);
eq(['2102'], Tree::members($root, 'staff'), 'our own member can be removed');

// Provider isolation applies to /Groups too. A token may neither see another
// provider's members nor add/remove them through a shared local group.
$groups('other')->patch('2002', [['op' => 'add', 'path' => 'members', 'value' => [['value' => '2103']]]]);
eq(['2102', '2103'], Tree::members($root, 'staff'), 'the owning provider can add its account');
$kcResource = $groups('kc')->get('2002');
eq([], array_column($kcResource['members'], 'value'), 'provider kc does not see provider other membership');
$groups('kc')->patch('2002', [['op' => 'remove', 'path' => 'members[value eq "2103"]']]);
eq(['2102', '2103'], Tree::members($root, 'staff'), 'provider kc cannot remove provider other membership');

// replace means "replace my members", not "replace the members".
$groups()->patch('2002', [['op' => 'replace', 'path' => 'members',
                           'value' => [['value' => '2101'], ['value' => '2102']]]]);
eq(['2102', '2103', '2101'], Tree::members($root, 'staff'), 'replace keeps unowned members and sets ours');

$resource = $groups()->get('2002');
eq('staff', $resource['displayName'], 'the group resource names the group');
eq(['2101'], array_column($resource['members'], 'value'), 'and lists only the members we own');

// remove on members with no value: all of them (RFC 7644 section 3.5.2.2) -- all of
// this provider's, that is; the hand-assigned and the other provider's members stay.
$groups()->patch('2002', [['op' => 'add', 'path' => 'members', 'value' => [['value' => '2100']]]]);
$groups()->patch('2002', [['op' => 'remove', 'path' => 'members']]);
eq(['2102', '2103'], Tree::members($root, 'staff'), 'remove with no value empties the group of our members only');
$groups('other')->patch('2002', [['op' => 'remove']]);
eq(['2102', '2103'], Tree::members($root, 'staff'), 'a remove naming no path removes nothing');

T::group('ScimGroups: creating groups, for a provider allowed to');

$root = Tree::build([
    ['name' => 'ours', 'uid' => '2100', 'scrambled_password' => '1', 'scim_ref' => 'kc|e1'],
    ['name' => 'handmade', 'uid' => '2102', 'password' => '$2y$10$abcdefghijklmnopqrstuv'],
], [
    ['name' => 'admins', 'gid' => '1999'],
    ['name' => 'staff', 'gid' => '2000'],
]);
$creator = fn(string $provider = 'kc') => new ScimGroups($provider, $base, null, true);

throws(fn() => $groups()->create(['displayName' => 'x']), 'not created', 'by default a group is not created');
throws(fn() => $groups()->replace('2000', ['displayName' => 'staff']), 'not created', 'nor replaced');
throws(fn() => $groups()->delete('2000'), 'not created', 'nor deleted');

$made = $creator()->create(['displayName' => 'VPN Users', 'members' => [['value' => '2100'], ['value' => '2102']]]);
eq('VPN Users', $made['displayName'] ?? null, 'the directory keeps the name it gave');
eq('2001', $made['id'] ?? null, 'with a gid above every group');
$node = null;
foreach ($root->system->group as $g) {
    if ((string)$g->gid === '2001') {
        $node = $g;
    }
}
eq('VPN_Users', (string)($node->name ?? ''), 'the firewall group has a name core accepts');
eq(0, count($node->priv ?? []), 'and no privilege at all');
truthy((string)($node->attributes()['uuid'] ?? '') !== '', 'and a uuid, so core can edit it');
eq(['2100'], Tree::members($root, 'VPN_Users'), 'only the accounts this provider owns become members');
eq(1, $creator()->search('displayName eq "VPN Users"', 1, 10)['totalResults'], 'found again by its directory name');
throws(fn() => $creator()->create(['displayName' => 'VPN Users']), 'already exists', 'a second one is a conflict');
throws(fn() => $creator()->create(['displayName' => 'staff']), 'already exists', 'so is the name of an existing group');
throws(fn() => $creator()->create(['displayName' => '']), 'required', 'a displayName is required');

$creator()->patch('2001', [['op' => 'replace', 'path' => 'displayName', 'value' => 'VPN Staff']]);
eq('VPN Staff', $creator()->get('2001')['displayName'], 'its creator may rename it');
eq([], Tree::members($root, 'VPN_Users'), 'renamed on the firewall too');
eq(['2100'], Tree::members($root, 'VPN_Staff'), 'with its members');
$creator()->patch('2001', [['op' => 'replace', 'value' => ['members' => []]]]);
eq([], Tree::members($root, 'VPN_Staff'), 'a replace without a path takes the members out of the value');
$creator()->patch('2001', [['op' => 'replace', 'value' => ['displayName' => 'VPN Staff']]]);
eq([], Tree::members($root, 'VPN_Staff'), 'and a displayName alone is not read as members');
$creator()->replace('2001', ['displayName' => 'VPN Staff', 'members' => [['value' => '2100']]]);
eq(['2100'], Tree::members($root, 'VPN_Staff'), 'PUT replaces the members');

throws(fn() => $creator()->patch('2000', [['op' => 'replace', 'path' => 'displayName', 'value' => 'x']]),
    'keeps its name', 'a group it did not create keeps its name');
throws(fn() => $creator()->delete('2000'), 'not created over SCIM', 'and is not deleted');
throws(fn() => $creator('other')->delete('2001'), 'not created over SCIM', 'nor is one another provider created');

$node->addChild('priv', 'page-dashboard-all');
throws(fn() => $creator()->delete('2001'), 'ACL privileges', 'once granted a privilege, it is out of reach');
unset($node->priv);
nothrow(fn() => $creator()->delete('2001'), 'without one, its creator deletes it');
throws(fn() => $creator()->get('2001'), 'not found', 'and it is gone');
eq(0, count($root->OPNsense->SSO->scimgroups->group ?? []), 'with its record');

T::group('ScimGroups: a new group never takes over a deleted one\'s gid');

$root = Tree::build([], [['name' => 'admins', 'gid' => '1999'], ['name' => 'staff', 'gid' => '2003']]);
eq('2004', $creator()->create(['displayName' => 'one'])['id'], 'the gaps below stay empty');
$creator()->delete('2004');
eq('2005', $creator()->create(['displayName' => 'two'])['id'], 'nor is one freed just now handed out again');
$root = Tree::build([], [['name' => 'admins', 'gid' => '1999']]);
$root->addChild('OPNsense')->addChild('captiveportal')->addChild('zones')->addChild('zone')->addChild('authEnforceGroup', '2007');
eq('2008', $creator()->create(['displayName' => 'three'])['id'], 'nor one a captive-portal zone still requires');

T::group('ScimFilter: what a directory may ask for');

use OPNsense\SSO\Scim\ScimFilter;

/** Compile against a fixed resource. */
function filterOn(array $resource, string $filter): bool
{
    $predicate = ScimFilter::compile($filter, fn(string $attr) => $resource[$attr] ?? null);
    return $predicate();
}

$row = ['username' => 'alice', 'externalid' => 'ext-1', 'active' => 'true', 'displayname' => 'Alice A'];

truthy(filterOn($row, 'userName eq "alice"'), 'a single eq still works');
falsy(filterOn($row, 'userName eq "bob"'), 'and still says no when it should');
truthy(filterOn($row, 'userName eq "ALICE"'), 'string comparison is case-insensitive per the spec');
// The reconciliation shapes that used to be refused outright, sending the client back to
// walking every page.
truthy(filterOn($row, 'userName eq "alice" and active eq "true"'), 'two terms joined by and');
falsy(filterOn($row, 'userName eq "alice" and active eq "false"'), 'and is not or');
truthy(filterOn($row, 'userName eq "bob" or externalId eq "ext-1"'), 'two terms joined by or');
truthy(filterOn($row, '(userName eq "bob" or externalId eq "ext-1") and active eq "true"'), 'parentheses group');
falsy(filterOn($row, 'userName eq "bob" or externalId eq "ext-2"'), 'or with neither side true');

// Everything else is refused rather than approximated: a client that believes it
// filtered, and did not, acts on every row that came back.
throws(fn() => filterOn($row, 'userName co "ali"'), 'only the "eq" operator', 'co is refused');
throws(fn() => filterOn($row, 'userType eq "x"'), 'not supported', 'an attribute we cannot index is refused');
throws(fn() => filterOn($row, 'userName eq'), 'incomplete filter', 'a truncated expression is refused');
throws(fn() => filterOn($row, '(userName eq "alice"'), 'unbalanced parentheses', 'an unclosed group is refused');
throws(fn() => filterOn($row, 'userName eq "alice" bogus'), 'unsupported filter', 'trailing junk is refused');

T::group('SCIM groups: records written before child elements');

$root = Tree::build([], [['name' => 'pushed', 'gid' => '2300']]);
$root->system->group[0]->addAttribute('uuid', 'a0a00000-0000-4000-8000-000000000000');
$record = $root->addChild('OPNsense')->addChild('SSO')->addChild('scimgroups')->addChild('group');
$record->addAttribute('uuid', 'a0a00000-0000-4000-8000-000000000000');
$record->addAttribute('provider', 'kc');
$record->addAttribute('display', 'Pushed & Co');
$owns = new ReflectionMethod(\OPNsense\SSO\Scim\ScimGroups::class, 'owns');
$scim = (new ReflectionClass(\OPNsense\SSO\Scim\ScimGroups::class))->newInstanceWithoutConstructor();
(new ReflectionProperty($scim, 'provider'))->setValue($scim, 'kc');
truthy($owns->invoke($scim, $root->system->group[0]), 'still recognised');
eq(1, \OPNsense\SSO\Scim\ScimGroups::normalizeRecords(), 'moved to child elements');
eq(['kc', 'Pushed & Co', ''], [(string)$record->provider, (string)$record->display, (string)$record['provider']], 'with what they said');
truthy($owns->invoke($scim, $root->system->group[0]), 'and recognised as before');
eq(0, \OPNsense\SSO\Scim\ScimGroups::normalizeRecords(), 'once');
