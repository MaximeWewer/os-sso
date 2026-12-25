<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use OPNsense\SSO\AccountStamps;
use OPNsense\SSO\LocalAccountWriter;
use OPNsense\SSO\Test\Tree;

/** What core's user model does on save: keep only the fields it knows (issue #13). */
function coreRewritesUsers(SimpleXMLElement $root): void
{
    foreach ($root->system->user as $user) {
        foreach (AccountStamps::FIELDS as $field) {
            unset($user->{$field});
        }
    }
}

T::group('AccountStamps: what os-sso knows about an account survives core rewriting it');

$writer = new LocalAccountWriter();
$root = Tree::build();
$alice = $writer->create(['name' => 'alice', 'sso_subject' => 'entra|sub-a']);
$writer->setField($alice, 'sso_groups', 'admins');
eq(0, count($alice->sso_owned) + count($alice->sso_subject) + count($alice->sso_groups), 'nothing is written on <user> itself');
eq('2000', (string)$root->OPNsense->SSO->accounts->account[0]['uid'], 'it is kept against the uid, under OPNsense/SSO');

coreRewritesUsers($root);
$alice = Tree::user($root, 'alice');
truthy($writer->isSsoManaged($alice), 'the account is still ours after core rewrote the users');
eq('entra|sub-a', $writer->bindingFor($alice, 'entra'), 'its binding is still there');
eq('alice', (string)($writer->findBySubject('entra|sub-a')->name ?? ''), 'and a login still finds it by subject');
eq('admins', $writer->stamp($alice, 'sso_groups'), 'and so is the group provenance');

T::group('AccountStamps: configurations written the old way');

$root = Tree::build([['name' => 'bob', 'uid' => '2001', 'sso_owned' => '1', 'sso_subject' => 'kc|sub-b']]);
$bob = Tree::user($root, 'bob');
truthy($writer->isSsoManaged($bob), 'stamps still on <user> are read');
truthy(AccountStamps::adopt($bob), 'adopt() moves them');
eq(0, count($bob->sso_owned) + count($bob->sso_subject), 'off the <user>');
eq('kc|sub-b', AccountStamps::value($bob, 'sso_subject'), 'and into the record');
falsy(AccountStamps::adopt($bob), 'a second adopt() has nothing to move');

// A write must clear the old copy, or the read merge would bring a stale value back.
$root = Tree::build([['name' => 'carol', 'uid' => '2002', 'sso_deprovisioned' => '1']]);
$carol = Tree::user($root, 'carol');
truthy(AccountStamps::set($carol, 'sso_deprovisioned', ''), 'clearing a stamp held the old way');
eq('', AccountStamps::value($carol, 'sso_deprovisioned'), 'leaves nothing to read back');

T::group('AccountStamps: records of deleted accounts are dropped');

$root = Tree::build([['name' => 'dave', 'uid' => '2003']]);
AccountStamps::set(Tree::user($root, 'dave'), 'sso_owned', '1');
$gone = $root->OPNsense->SSO->accounts->addChild('account');
$gone->addAttribute('uid', '1999');
eq(1, AccountStamps::prune(), 'one orphan is pruned');
eq(['2003'], array_map(fn($a) => (string)$a['uid'], iterator_to_array($root->OPNsense->SSO->accounts->account, false)), 'the live one stays');

T::group('AccountStamps: a deleted account\'s record does not pass to the next holder of its uid');

// Core gives a new account the lowest free uid: delete alice, create bob by hand, and
// bob gets alice's uid. Her record must not make him hers.
$writer = new LocalAccountWriter();
$root = Tree::build();
$alice = $writer->create(['name' => 'alice', 'sso_subject' => 'entra|sub-a']);
$uid = (string)$alice->uid;
truthy((string)$root->OPNsense->SSO->accounts->account[0]['user'] !== '', 'a record names its account');
unset($root->system->user[0]);
$bob = $root->system->addChild('user');
$bob->addAttribute('uuid', 'b0b00000-0000-4000-8000-000000000000');
$bob->addChild('name', 'bob');
$bob->addChild('uid', $uid);
$bob->addChild('password', '$2y$10$abcdefghijklmnopqrstuv');
falsy($writer->isSsoManaged($bob), 'the new holder of the uid is not an SSO account');
eq('', $writer->bindingFor($bob, 'entra'), 'and carries no IdP binding');
eq(null, $writer->findBySubject('entra|sub-a'), 'so the deleted account\'s login finds nobody');
AccountStamps::set($bob, 'sso_groups', 'staff');
eq(1, count($root->OPNsense->SSO->accounts->account), 'a record of his own replaces the stale one');
eq('', AccountStamps::value($bob, 'sso_subject'), 'without the stale binding');
eq(0, AccountStamps::prune(), 'nothing left to prune');

$root = Tree::build([['name' => 'carl', 'uid' => '2040']]);
Tree::user($root, 'carl')->addAttribute('uuid', 'ca400000-0000-4000-8000-000000000000');
$stale = $root->addChild('OPNsense')->addChild('SSO')->addChild('accounts')->addChild('account');
$stale->addAttribute('uid', '2040');
$stale->addAttribute('user', 'dead0000-0000-4000-8000-000000000000');
$stale->addChild('sso_owned', '1');
falsy($writer->isSsoManaged(Tree::user($root, 'carl')), 'a record naming another account is not read');
eq(1, AccountStamps::prune(), 'and is pruned');

T::group('AccountStamps: records written before they named their account');

$root = Tree::build([['name' => 'dora', 'uid' => '2050'], ['name' => 'ed', 'uid' => '2051'], ['name' => 'ed2', 'uid' => '2051']]);
$legacy = $root->addChild('OPNsense')->addChild('SSO')->addChild('accounts');
foreach (['2050', '2051', '2099'] as $u) {
    $r = $legacy->addChild('account');
    $r->addAttribute('uid', $u);
    $r->addChild('sso_owned', '1');
}
truthy($writer->isSsoManaged(Tree::user($root, 'dora')), 'a legacy record is still read');
eq(1, AccountStamps::prune(), 'the record of a uid nobody holds is pruned');
eq(1, AccountStamps::claimLegacy(), 'only the uid held by one account is tied');
$dora = Tree::user($root, 'dora');
eq((string)$dora['uuid'], (string)$legacy->account[0]['user'], 'to that account\'s uuid');
eq('', (string)$legacy->account[1]['user'], 'a uid two accounts share stays untied');
eq(0, AccountStamps::claimLegacy(), 'a second run ties nothing');

T::group('AccountStamps: bindings core already erased come back from a backup');

$dir = sys_get_temp_dir() . '/os-sso-backups-' . getmypid();
@mkdir($dir);
// The revision before core's rewrite: stamps still on <user>, the old way.
file_put_contents("$dir/config-100.xml", '<opnsense><system>'
    . '<user><name>erin</name><uid>2010</uid><password>*</password><scrambled_password>1</scrambled_password>'
    . '<sso_owned>1</sso_owned><sso_subject>entra|sub-e</sso_subject><sso_groups>admins</sso_groups><sso_deprovisioned>1</sso_deprovisioned></user>'
    . '<user><name>frank</name><uid>2011</uid><password>*</password><sso_owned>1</sso_owned><sso_subject>entra|sub-f</sso_subject></user>'
    . '<user><name>gina</name><uid>2012</uid><password>*</password><sso_owned>1</sso_owned><sso_subject>entra|sub-g</sso_subject></user>'
    . '</system></opnsense>');
// Today: core has rewritten them all. frank has since been given a real password,
// and uid 2012 now belongs to someone else by name.
$root = Tree::build([
    ['name' => 'erin', 'uid' => '2010', 'password' => '*', 'scrambled_password' => '1'],
    ['name' => 'frank', 'uid' => '2011', 'password' => '$2y$10$abcdefghijklmnopqrstuv'],
    ['name' => 'gino', 'uid' => '2012', 'password' => '*'],
]);
eq(['erin'], AccountStamps::recover(["$dir/config-100.xml"]), 'only the account that is still the same IdP-only one is recovered');
$erin = Tree::user($root, 'erin');
truthy($writer->isSsoManaged($erin), 'it is ours again');
eq('entra|sub-e', $writer->bindingFor($erin, 'entra'), 'with its binding');
eq('', $writer->stamp($erin, 'sso_groups'), 'but not its past group provenance');
eq('', $writer->stamp($erin, 'sso_deprovisioned'), 'nor a past deprovisioning');
falsy($writer->isSsoManaged(Tree::user($root, 'frank')), 'an account given a local password since is left alone');
falsy($writer->isSsoManaged(Tree::user($root, 'gino')), 'a uid now carrying another name is left alone');
eq([], AccountStamps::recover(["$dir/config-100.xml"]), 'and nothing is recovered twice');
array_map('unlink', glob("$dir/*"));
rmdir($dir);

T::group('AccountStamps: records in the shape the HA sync carries');

$root = Tree::build([['name' => 'erin', 'uid' => '2050'], ['name' => 'finn', 'uid' => '2051']]);
$erin = Tree::user($root, 'erin');
AccountStamps::set($erin, 'sso_deprovisioned', '1');
$records = $root->OPNsense->SSO->accounts;
truthy((string)$records->account[0]['uuid'] !== '', 'a record has an id of its own');
AccountStamps::set($erin, 'sso_deprovisioned', '');
eq(0, count($records->account), 'one that holds nothing any more is dropped');
$old = $records->addChild('account');
$old->addAttribute('uid', '2051');
$old->addAttribute('user', 'f1220000-0000-4000-8000-000000000000');
$old->addChild('sso_owned', '1');
$records->addChild('account')->addAttribute('uid', '2050');
eq(2, AccountStamps::normalize(), 'records from before are brought in line');
eq(1, count($records->account), 'the empty one goes');
truthy((string)$records->account[0]['uuid'] !== '', 'the other gets an id');
eq(0, AccountStamps::normalize(), 'once');
