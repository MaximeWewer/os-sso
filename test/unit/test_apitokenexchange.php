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
Tree::build([
    ['name' => 'ci-deploy', 'uid' => '2200'],
    ['name' => 'root', 'uid' => '0'],
    ['name' => 'old-bot', 'uid' => '2201', 'disabled' => '1'],
]);
$auth = new stdClass();
$auth->ssoApiExchange = true;
$auth->ssoApiUsers = 'repository=acme/infra => ci-deploy; repository=acme/root => root; repository=acme/old => old-bot; repository=acme/ghost => ghost';
$auth->ssoApiKeyMinutes = 0;
$minted = [];
$revoked = [];
$exchange = new ApiTokenExchange(
    function (string $user) use (&$minted) {
        $minted[] = $user;
        return ['key' => 'key-' . count($minted), 'secret' => 'secret-' . count($minted)];
    },
    function (string $user, string $key) use (&$revoked) {
        $revoked[] = [$user, $key];
        return true;
    }
);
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
foreach (ApiKeyRecords::all() as $file => $record) {
    unlink($file);
}

$out = $exchange->exchange($auth, 'github', $token('acme/infra'), '192.0.2.7');
eq(['api_key' => 'key-1', 'api_secret' => 'secret-1', 'username' => 'ci-deploy', 'expires_in' => 900], $out, 'a key for the mapped account, fifteen minutes by default');
eq(1, count(ApiKeyRecords::all()), 'recorded for the sweeper');
falsy(str_contains(json_encode(ApiKeyRecords::all()), 'secret-1'), 'never with its secret');
truthy(str_contains(implode("\n", $lines), 'event=api_key_issued user=ci-deploy provider=github subject=repo:acme/infra minutes=15 ip=192.0.2.7'), 'in the audit log');

throws(fn() => $exchange->exchange($auth, 'github', $token('acme/web'), ''), 'no API rule', 'a token no rule matches gets nothing');
throws(fn() => $exchange->exchange($auth, 'github', $token('acme/root'), ''), 'may not name root', 'root is never handed out');
throws(fn() => $exchange->exchange($auth, 'github', $token('acme/old'), ''), 'disabled', 'nor a disabled account');
throws(fn() => $exchange->exchange($auth, 'github', $token('acme/ghost'), ''), 'does not exist', 'nor one that does not exist');
$auth->ssoApiExchange = false;
throws(fn() => $exchange->exchange($auth, 'github', $token('acme/infra'), ''), 'does not exchange', 'nor anything from a provider that does not exchange');
eq(['ci-deploy'], $minted, 'only the one key was ever minted');

$auth->ssoApiKeyMinutes = 99999;
eq(1440, ApiTokenExchange::minutes($auth), 'a key lives a day at most');

T::group('API token exchange: the sweeper deletes the keys');

eq(0, ApiKeyRecords::expire(time(), fn($u, $k) => $revoked[] = [$u, $k]), 'not before their time');
eq(1, ApiKeyRecords::expire(time() + 901, function ($u, $k) use (&$revoked) {
    $revoked[] = [$u, $k];
    return true;
}), 'deleted once it is up');
eq([['ci-deploy', 'key-1']], $revoked, 'from the account it was minted for');
eq([], ApiKeyRecords::all(), 'and off the books');
truthy(str_contains(implode("\n", $lines), 'event=api_key_expired user=ci-deploy provider=github'), 'in the audit log');
AuditLog::$sink = null;

T::group('API rules: list claims');

$rules = ApiTokenExchange::parseRules('roles=opnsense-admins & username=alice => alice; roles=ops-* => ops');
eq('alice', ApiTokenExchange::match($rules, ['username' => 'alice', 'roles' => ['access', 'opnsense-admins']]), 'one value of a list is enough');
eq('ops', ApiTokenExchange::match($rules, ['username' => 'bob', 'roles' => ['ops-backup']]), 'patterns apply to each value');
eq(null, ApiTokenExchange::match($rules, ['username' => 'alice', 'roles' => ['access']]), 'no value matches, no key');
eq(null, ApiTokenExchange::match($rules, ['username' => 'alice', 'roles' => [['opnsense-admins']]]), 'nested lists do not count');
