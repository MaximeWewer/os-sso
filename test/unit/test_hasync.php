<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * A revocation made on the master has to reach the HA backup before a failover brings
 * the account back. What is checked here: only an operator who already synchronises
 * users and groups gets the push, to the URL core's own sync uses; a burst of changes is
 * one push; a change made during a push is pushed next; nothing leaves a backup; a failed
 * push is logged and stays pending for the sweeper.
 */

use OPNsense\SSO\AuditLog;
use OPNsense\SSO\HaSync;

function haTree(string $peer, string $items, string $webgui = '<protocol>https</protocol><port>4443</port>'): void
{
    \OPNsense\Core\Config::useTree(new \SimpleXMLElement(
        "<opnsense><system><webgui>$webgui</webgui></system><hasync><synchronizetoip>$peer</synchronizetoip>"
        . "<username>hauser</username><password>s3cret</password><syncitems>$items</syncitems></hasync></opnsense>"
    ));
}

T::group('HaSync: only when users and groups are synchronised, to core\'s URL');

haTree('', 'users');
eq(null, HaSync::target(), 'no peer: nothing to push');
haTree('10.0.0.2', 'rules,aliases');
eq(null, HaSync::target(), 'a peer that is not sent users and groups: the operator\'s choice stands');
haTree('10.0.0.2', 'rules,users,aliases');
eq(['url' => 'https://10.0.0.2:4443/xmlrpc.php', 'username' => 'hauser', 'password' => 's3cret'], HaSync::target(), 'an address takes the WebGUI protocol and port');
haTree('fd00::2', 'users', '<protocol>https</protocol>');
eq('https://[fd00::2]/xmlrpc.php', HaSync::target()['url'] ?? null, 'an IPv6 address is bracketed');
haTree('https://peer.example.test:8443/', 'users');
eq('https://peer.example.test:8443/xmlrpc.php', HaSync::target()['url'] ?? null, 'a URL is used as given');

$tree = ['system' => ['user' => [['name' => 'a'], ['name' => 'local', 'nosync' => '1']], 'group' => [['name' => 'g']]]];
HaSync::removeNosync($tree);
eq([['name' => 'a']], array_values($tree['system']['user']), 'a record flagged nosync stays home, as with core\'s sync');

T::group('HaSync: the records travel with the accounts');

haTree('10.0.0.2', 'users');
eq(['accounts' => '', 'scimgroups' => ''], HaSync::records(), 'none here: the peer\'s are emptied, not left as they are');
$root = \OPNsense\SSO\Test\Tree::build(
    [['name' => 'alice', 'uid' => '2100', 'scrambled_password' => '1']],
    [['name' => 'admins', 'gid' => '1999', 'priv' => ['page-all'], 'member' => '2100']]
);
$alice = \OPNsense\SSO\Test\Tree::user($root, 'alice');
\OPNsense\SSO\AccountStamps::add($alice, 'sso_subject', 'kc|a');
\OPNsense\SSO\AccountStamps::add($alice, 'sso_subject', 'saml|a');
\OPNsense\SSO\Elevation::grant($alice, 'admins', 1_800_000_900);
$sent = HaSync::records()['accounts']['account'] ?? null;
eq(1, count($sent ?? []), 'a single record is still a list, so the peer replaces its own');
eq([['kc|a', 'saml|a'], ['admins|1800000900']], [$sent[0]['sso_subject'], $sent[0]['sso_elevated']], 'with the bindings, and when an elevation ends');
eq((string)$alice['uuid'], $sent[0]['@attributes']['user'] ?? null, 'and whose it is');
truthy(($sent[0]['@attributes']['uuid'] ?? '') !== '', 'and an id of its own, which is what makes core replace it');

T::group('HaSync: a burst is one push, a change during a push goes next');

$dir = sys_get_temp_dir() . '/sso-hasync-' . getmypid();
@mkdir($dir, 0700);
HaSync::$dir = $dir;
$clock = 1_800_000_000.0;
HaSync::$clock = function () use (&$clock) {
    return $clock;
};
$spawned = 0;
HaSync::$spawn = function () use (&$spawned) {
    $spawned++;
};
HaSync::$isBackup = fn() => false;
$pushes = [];
$onPush = null;
HaSync::$push = function (array $target, array $sections) use (&$pushes, &$onPush) {
    $pushes[] = [$target['url'], $sections];
    if ($onPush !== null) {
        ($onPush)();
    }
};
$lines = [];
AuditLog::$sink = function (int $priority, string $line) use (&$lines) {
    $lines[] = [$priority, $line];
};
// Every second waited, the clock moves; a burst of three changes arrives meanwhile.
$burst = 3;
HaSync::$sleep = function (int $s) use (&$clock, &$burst) {
    $clock += $s;
    if ($burst-- > 0) {
        HaSync::changed();
    }
};

haTree('', '');
HaSync::changed();
eq(0, $spawned, 'nothing synchronised: no run is started');
eq('none', HaSync::run(), 'and nothing is pending');

haTree('10.0.0.2', 'users');
HaSync::changed();
eq(1, $spawned, 'a change starts a background run');
eq('pushed', HaSync::run(), 'which pushes');
eq(1, count($pushes), 'the burst that came while it waited in one push');
eq(4, $spawned, 'every change of the burst asked for a run');
eq(['https://10.0.0.2:4443/xmlrpc.php', ['system.user', 'system.group', 'OPNsense.SSO.accounts', 'OPNsense.SSO.scimgroups']], $pushes[0], 'users, groups and os-sso\'s records of them only, to the peer');
eq('none', HaSync::run(), 'nothing left pending');

$pushes = [];
$burst = 0;
$once = true;
$onPush = function () use (&$once, &$clock) {
    if ($once) {
        $once = false;
        $clock += 1;
        HaSync::changed();
    }
};
HaSync::changed();
eq('pushed', HaSync::run(), 'a change made during a push');
eq(2, count($pushes), 'is pushed by the same run, after it');
$onPush = null;

T::group('HaSync: a backup sends nothing, a failure stays pending');

$pushes = [];
HaSync::$isBackup = fn() => true;
HaSync::changed();
eq('backup', HaSync::run(), 'a CARP backup does not push');
eq([], $pushes, 'nothing sent');
eq('none', HaSync::run(), 'and drops the change');
HaSync::$isBackup = fn() => false;

HaSync::$push = function () {
    throw new \RuntimeException("fetch error. remote host down?\n(Connection refused)");
};
HaSync::changed();
eq('failed', HaSync::run(), 'a peer that does not answer');
eq(
    [LOG_ERR, 'os-sso: event=ha_sync_failed peer=https://10.0.0.2:4443/xmlrpc.php error="fetch error. remote host down? (Connection refused)"'],
    end($lines) ?: null,
    'is an audit error naming the peer'
);
falsy(HaSync::stale(), 'the change stays pending, not yet stale');
$clock += HaSync::STALE;
truthy(HaSync::stale(), 'until the sweeper retries it');
HaSync::$push = function () use (&$pushes) {
    $pushes[] = 'retry';
};
eq('pushed', HaSync::run(), 'and the retry pushes it');
falsy(HaSync::stale(), 'nothing pending after');

T::group('HaSync: one run at a time');

$fp = fopen($dir . '/ha-sync.lock', 'c');
flock($fp, LOCK_EX);
HaSync::changed();
// flock is per open file description: a second handle in the same process conflicts.
eq('busy', HaSync::run(), 'a second run leaves to the one holding the lock');
flock($fp, LOCK_UN);
fclose($fp);
eq('pushed', HaSync::run(), 'which pushes the change');

array_map('unlink', glob($dir . '/*'));
@rmdir($dir);
HaSync::$dir = HaSync::$clock = HaSync::$spawn = HaSync::$isBackup = HaSync::$push = HaSync::$sleep = null;
AuditLog::$sink = null;
