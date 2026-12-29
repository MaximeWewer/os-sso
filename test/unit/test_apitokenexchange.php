<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * A JWT a platform signed, traded for an OPNsense API key that lives a few minutes,
 * for the account the operator's rules name -- and deleted again when its time is up.
 */

use OPNsense\SSO\ApiKeyRecords;
use OPNsense\SSO\ApiTokenExchange;
use OPNsense\SSO\AuditLog;
use OPNsense\SSO\NormalizedIdentity;
use OPNsense\SSO\Test\Tree;

T::group('API token exchange: the rules');

$rules = ApiTokenExchange::parseRules(
    'repository=acme/infra & ref=refs/heads/main => ci-deploy; sub=repo:acme/*:environment:prod => prod-api'
);
eq(2, count($rules), 'rules separated by ;');
eq([['repository', 'acme/infra'], ['ref', 'refs/heads/main']], $rules[0]['when'], 'conditions separated by &');
eq('ci-deploy', ApiTokenExchange::match($rules, ['repository' => 'acme/infra', 'ref' => 'refs/heads/main']), 'every condition holds');
eq(null, ApiTokenExchange::match($rules, ['repository' => 'acme/infra', 'ref' => 'refs/heads/feature']), 'one that does not: no match');
eq('prod-api', ApiTokenExchange::match($rules, ['sub' => 'repo:acme/web:environment:prod']), 'a shell pattern');
eq(null, ApiTokenExchange::match($rules, ['sub' => 'repo:ACME/web:environment:prod']), 'case-sensitive');
eq('ci-deploy', ApiTokenExchange::match($rules, ['repository' => ['acme/infra'], 'ref' => 'refs/heads/main']), 'a list holds when one of its values does');
eq([], ApiTokenExchange::validate(''), 'no rules is valid (and matches nothing)');
foreach (['a=b', 'a=b =>', '=> user', 'a => user', 'a= & b=c => user'] as $bad) {
    truthy(ApiTokenExchange::validate($bad) !== [], "refused: {$bad}");
}

T::group('API token exchange: what is handed out');

if (!stateDirUsable()) {
    T::skip('the exchange itself', 'needs a writable /var/db/os-sso');
    return;
}
$root = Tree::build([
    ['name' => 'ci-deploy', 'uid' => '2200'],
    ['name' => 'root', 'uid' => '0'],
    ['name' => 'old-bot', 'uid' => '2201', 'disabled' => '1'],
    ['name' => 'twin', 'uid' => '2202'],
    ['name' => 'admin-twin', 'uid' => '2202'],
]);
$auth = new stdClass();
$auth->ssoApiExchange = true;
$auth->ssoApiUsers = 'repository=acme/infra => ci-deploy; repository=acme/root => root; repository=acme/old => old-bot; repository=acme/ghost => ghost; repository=acme/twin => twin';
$auth->ssoApiKeyMinutes = 0;
$minted = [];
$exchange = new ApiTokenExchange(function (string $user, string $provider, int $expires) use (&$minted, $root) {
    $minted[] = $user;
    $key = 'key-' . count($minted);
    ApiKeyRecords::stamp(Tree::user($root, $user), $key, $provider, $expires);
    return ['key' => $key, 'secret' => 'secret-' . count($minted)];
});
$token = function (string $repository): NormalizedIdentity {
    $id = new NormalizedIdentity('gh');
    $id->subject = 'repo:' . $repository;
    $id->raw = ['sub' => 'repo:' . $repository, 'repository' => $repository];
    return $id;
};
$lines = [];
AuditLog::$sink = function (int $priority, string $line) use (&$lines) {
    $lines[] = $line;
};

$out = $exchange->exchange($auth, 'github', $token('acme/infra'), '192.0.2.7');
eq(['api_key' => 'key-1', 'api_secret' => 'secret-1', 'username' => 'ci-deploy', 'expires_in' => 900], $out, 'a key for the mapped account, fifteen minutes by default');
eq(1, count(ApiKeyRecords::all()), 'recorded for the sweeper');
falsy(str_contains(json_encode(ApiKeyRecords::all()), 'secret-1'), 'never with its secret');
truthy(str_contains(implode("\n", $lines), 'event=api_key_issued user=ci-deploy provider=github subject=repo:acme/infra minutes=15 ip=192.0.2.7'), 'in the audit log');

throws(fn() => $exchange->exchange($auth, 'github', $token('acme/web'), ''), 'no API rule', 'a token no rule matches gets nothing');
throws(fn() => $exchange->exchange($auth, 'github', $token('acme/root'), ''), 'may not name root', 'root is never handed out');
throws(fn() => $exchange->exchange($auth, 'github', $token('acme/old'), ''), 'disabled', 'nor a disabled account');
throws(fn() => $exchange->exchange($auth, 'github', $token('acme/ghost'), ''), 'does not exist', 'nor one that does not exist');
throws(fn() => $exchange->exchange($auth, 'github', $token('acme/twin'), ''), 'shares its uid', 'nor one whose uid is another account\'s too');
$auth->ssoRequiredGroups = ['deployers'];
throws(fn() => $exchange->exchange($auth, 'github', $token('acme/infra'), ''), 'none of the groups required', 'nor one outside the provider\'s required groups, whatever the rules say');
$member = $token('acme/infra');
$member->groups = ['deployers'];
eq('ci-deploy', $exchange->exchange($auth, 'github', $member, '')['username'], 'a member of one is served');
$auth->ssoRequiredGroups = [];
array_pop($minted);
foreach (ApiKeyRecords::all() as $record) {
    if ($record['key'] === 'key-2') {
        \OPNsense\SSO\AccountStamps::remove(Tree::user($root, 'ci-deploy'), ApiKeyRecords::FIELD, $record['stamp']);
    }
}
$auth->ssoApiExchange = false;
throws(fn() => $exchange->exchange($auth, 'github', $token('acme/infra'), ''), 'does not exchange', 'nor anything from a provider that does not exchange');
eq(['ci-deploy'], $minted, 'only the one key was ever minted');

$auth->ssoApiKeyMinutes = 99999;
eq(1440, ApiTokenExchange::minutes($auth), 'a key lives a day at most');

T::group('API token exchange: the sweeper deletes the keys');

$asked = [];
$there = ['key-1', 'key-old'];
$delete = function (array $keys) use (&$asked, &$there) {
    $asked[] = $keys;
    return array_values(array_intersect($keys, $there));
};

eq(0, ApiKeyRecords::expire(time(), $delete), 'not before their time');
eq([], $asked, 'nor is anything looked for');
// Between the exchange and the end, somebody renames the account: the record follows it,
// and the key is found by itself.
Tree::user($root, 'ci-deploy')->name = 'ci-release';
throws(fn() => ApiKeyRecords::expire(time() + 901, fn() => throw new RuntimeException('disk full')), 'disk full', 'a deletion that fails');
eq(1, count(ApiKeyRecords::all()), 'keeps the record for the next run');
$saves = \OPNsense\Core\Config::$lockedSaves;
eq(1, ApiKeyRecords::expire(time() + 901, $delete), 'deleted once it is up');
eq([['key-1']], $asked, 'by the key itself, whatever the account is called now');
eq($saves + 1, \OPNsense\Core\Config::$lockedSaves, 'key and record in one save, under the lock');
eq([], ApiKeyRecords::all(), 'and off the books');
truthy(str_contains(implode("\n", $lines), 'event=api_key_expired user=ci-release provider=github'), 'in the audit log');

$lines = [];
ApiKeyRecords::stamp(Tree::user($root, 'ci-release'), 'key-gone', 'github', time() - 1);
eq(0, ApiKeyRecords::expire(time(), $delete), 'one the operator deleted first is not counted');
eq([[], []], [ApiKeyRecords::all(), $lines], 'its record goes, and the log does not claim a deletion');

$file = \OPNsense\SSO\StateDir::path('api-keys') . '/old.json';
file_put_contents($file, json_encode(['user' => 'renamed-since', 'key' => 'key-old', 'provider' => 'github', 'expires' => time() - 1]));
eq(1, ApiKeyRecords::expire(time(), $delete), 'a key recorded in a file before the upgrade still ends');
falsy(is_file($file), 'with its file');
AuditLog::$sink = null;

T::group('API rules: list claims');

$rules = ApiTokenExchange::parseRules('roles=opnsense-admins & username=alice => alice; roles=ops-* => ops');
eq('alice', ApiTokenExchange::match($rules, ['username' => 'alice', 'roles' => ['access', 'opnsense-admins']]), 'one value of a list is enough');
eq('ops', ApiTokenExchange::match($rules, ['username' => 'bob', 'roles' => ['ops-backup']]), 'patterns apply to each value');
eq(null, ApiTokenExchange::match($rules, ['username' => 'alice', 'roles' => ['access']]), 'no value matches, no key');
eq(null, ApiTokenExchange::match($rules, ['username' => 'alice', 'roles' => [['opnsense-admins']]]), 'nested lists do not count');

T::group('ApiTokenExchange: a server that bounds no replay is reported');

$bounds = fn(bool $exchange, int $age, bool $once) => ApiTokenExchange::unbounded((object)[
    'ssoApiExchange' => $exchange, 'ssoJwtMaxAge' => $age, 'ssoJwtSingleUse' => $once,
]);
truthy($bounds(true, 0, false), 'the exchange with neither limit');
falsy($bounds(true, 300, false), 'not with a maximum age');
falsy($bounds(true, 0, true), 'nor with single use');
falsy($bounds(false, 0, false), 'nor without the exchange');
