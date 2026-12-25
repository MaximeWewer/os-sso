<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * An IdP the firewall cannot reach stops every login through it. What is checked here:
 * which providers have anything to probe, that one lost probe is not an outage, that
 * the audit log hears about the change and not every ten minutes, and that the outage
 * is dated from its first failure.
 */

use OPNsense\SSO\AuditLog;
use OPNsense\SSO\IdpHealth;

/** config.xml with the given authservers. */
function healthTree(array $servers): void
{
    $root = new \SimpleXMLElement('<opnsense><system/></opnsense>');
    foreach ($servers as $fields) {
        $node = $root->system->addChild('authserver');
        foreach ($fields as $key => $value) {
            $node->addChild($key, htmlspecialchars($value, ENT_XML1));
        }
    }
    \OPNsense\Core\Config::useTree($root);
}

$node = fn(array $fields) => new \SimpleXMLElement('<authserver>' . implode('', array_map(
    fn($k, $v) => "<$k>" . htmlspecialchars($v, ENT_XML1) . "</$k>",
    array_keys($fields),
    $fields
)) . '</authserver>');

T::group('IdpHealth: what has something to probe');

truthy(IdpHealth::hasRemote($node(['type' => 'oidc', 'sso_issuer' => 'https://idp.test/realms/x'])), 'an OIDC issuer');
truthy(IdpHealth::hasRemote($node(['type' => 'saml', 'sso_idp_metadata_url' => 'https://idp.test/md'])), 'a SAML metadata URL');
falsy(IdpHealth::hasRemote($node(['type' => 'saml', 'sso_idp_sso_url' => 'https://idp.test/sso'])), 'not a SAML IdP configured by hand');
truthy(IdpHealth::hasRemote($node(['type' => 'jwt', 'sso_jwt_jwks_url' => 'https://proxy.test/jwks'])), 'a forward-auth JWKS URL');
falsy(IdpHealth::hasRemote($node(['type' => 'jwt', 'sso_jwt_public_key' => 'PEM'])), 'not a static forward-auth key');
falsy(IdpHealth::hasRemote($node(['type' => 'ldap', 'host' => 'ldap.test'])), 'nor what os-sso does not own');

T::group('IdpHealth: down after two failures, logged on the change only');

$lines = [];
AuditLog::$sink = function (int $priority, string $line) use (&$lines) {
    $lines[] = [$priority, $line];
};
IdpHealth::$stateFile = tempnam(sys_get_temp_dir(), 'sso-health');
@unlink(IdpHealth::$stateFile);
$reachable = ['kc' => true, 'ak' => true];
IdpHealth::$probe = function (\SimpleXMLElement $server) use (&$reachable) {
    if (!$reachable[(string)$server->name]) {
        throw new \RuntimeException("https://idp.test/.well-known/openid-configuration:\n Connection refused");
    }
};
healthTree([
    ['type' => 'oidc', 'name' => 'kc', 'sso_issuer' => 'https://kc.test/realms/x'],
    ['type' => 'saml', 'name' => 'ak', 'sso_idp_metadata_url' => 'https://ak.test/md'],
    ['type' => 'saml', 'name' => 'manual', 'sso_idp_sso_url' => 'https://manual.test/sso'],
]);

$t = 1_800_000_000;
eq(['probed' => 2, 'down' => 0], IdpHealth::run($t), 'the two remote providers are probed, the manual one is not');
eq([], $lines, 'all answering: nothing to say');
eq('up', IdpHealth::status()['kc']['state'] ?? null, 'and the state is kept');

$reachable['kc'] = false;
eq(['probed' => 2, 'down' => 0], IdpHealth::run($t + 600), 'one failure is not an outage');
eq('failing', IdpHealth::status()['kc']['state'] ?? null, 'only failing');
eq([], $lines, 'and stays out of the audit log');

eq(['probed' => 2, 'down' => 1], IdpHealth::run($t + 1200), 'the second one in a row is');
eq(1, count($lines), 'one line');
eq(LOG_ERR, $lines[0][0] ?? null, 'as an error');
eq(
    'os-sso: event=idp_unreachable provider=kc error="https://idp.test/.well-known/openid-configuration: Connection refused" failures=2 since=' . gmdate('Y-m-d\TH:i:s\Z', $t + 600),
    $lines[0][1] ?? null,
    'naming the provider, the error on one line and the first failure'
);
eq($t + 600, IdpHealth::status()['kc']['since'] ?? null, 'down since the first failure');

IdpHealth::run($t + 1800);
IdpHealth::run($t + 2400);
eq(1, count($lines), 'still down is not said again');

$reachable['kc'] = true;
eq(['probed' => 2, 'down' => 0], IdpHealth::run($t + 3000), 'answering again');
eq(2, count($lines), 'one more line');
eq([LOG_NOTICE, 'os-sso: event=idp_recovered provider=kc down_for=2400'], $lines[1] ?? null, 'idp_recovered, with how long it was down');
eq('up', IdpHealth::status()['kc']['state'] ?? null, 'up again');

$lines = [];
$reachable['ak'] = false;
IdpHealth::run($t + 3600);
$reachable['ak'] = true;
IdpHealth::run($t + 4200);
eq([], $lines, 'a single blip leaves no trace in the audit log');

healthTree([['type' => 'oidc', 'name' => 'kc', 'sso_issuer' => 'https://kc.test/realms/x']]);
IdpHealth::run($t + 4800);
eq(['kc'], array_keys(json_decode((string)file_get_contents(IdpHealth::$stateFile), true)), 'a removed provider is forgotten');

@unlink(IdpHealth::$stateFile);
IdpHealth::$stateFile = null;
IdpHealth::$probe = null;
AuditLog::$sink = null;
