<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use OPNsense\Core\Backend;
use OPNsense\SSO\SessionRegistry;
use OPNsense\SSO\VpnAuthorizer;

T::group('VpnAuthorizer: the verdict names the provider the login was completed at');

Backend::$calls = [];
VpnAuthorizer::authorize('ABCdef01', 'alice', '203.0.113.7', 'Corp IdP');
[$action, $params] = Backend::$calls[0];
eq('sso vpn_verdict', $action, 'the verdict goes through configd');
eq(['def01', '1', '203.0.113.7', 'alice', hash('sha256', 'Corp IdP')], $params, 'with the provider as a SHA-256');
eq(
    hash('sha256', 'its provider'),
    VpnAuthorizer::providerSum("it's provider"),
    'hashed as vpn.conf holds it, single quotes dropped'
);

$threw = false;
try {
    VpnAuthorizer::authorize('', 'alice', '203.0.113.7', 'Corp IdP');
} catch (\RuntimeException $e) {
    $threw = true;
}
truthy($threw, 'an empty session id is refused before configd');

Backend::$calls = [];
VpnAuthorizer::authorize('abc123', 'a.b+c@corp.example', '203.0.113.7', 'Corp IdP');
eq('a.b+c@corp.example', Backend::$calls[0][1][3], 'an email username reaches the username check whole');

T::group('configd: every sso action is called with the parameters its definition takes');

// configd refuses a call whose argument count differs from the action's "parameters:"
// line ("Parameter mismatch") -- which a unit test calling the script directly never
// sees, and which broke every VPN login once the verdict grew a fifth argument.
// Read the way configd does, not as an INI file: its values are not quoted.
$conf = [];
$section = '';
foreach (file(__DIR__ . '/../../src/opnsense/service/conf/actions.d/actions_sso.conf') as $line) {
    if (preg_match('/^\[([^\]]+)\]/', $line, $m)) {
        $section = $m[1];
    } elseif ($section !== '' && preg_match('/^parameters:(.*)$/', trim($line), $m)) {
        $conf[$section] = $m[1];
    }
}
$takes = fn(string $action) => substr_count($conf[$action] ?? '', '%s');
eq(count($params), $takes('vpn_verdict'), 'vpn_verdict: as many as VpnAuthorizer passes');

T::group('VpnAuthorizer: a revocation knows every name the tunnel may go by');

Backend::$answers['sso vpn_verdict'] = "ok alice\nlaptop-42";
eq("alice\nlaptop-42", VpnAuthorizer::authorize('abc123', 'alice', '203.0.113.7', 'kc'),
    'the name the client sent and its certificate name both come back');
Backend::$answers['sso vpn_verdict'] = "ok\nlaptop-42";
eq('laptop-42', VpnAuthorizer::authorize('abc123', 'alice', '203.0.113.7', 'kc'),
    'with no name sent, the certificate name alone');
Backend::$answers['sso vpn_verdict'] = 'ok alice';
eq('alice', VpnAuthorizer::authorize('abc123', 'alice', '203.0.113.7', 'kc'), 'and a one-line verdict still reads');
unset(Backend::$answers['sso vpn_verdict']);

T::group('VpnAuthorizer: no tunnel without a record of it');

if (!stateDirUsable()) {
    T::skip('the group', 'needs a writable /var/db/os-sso');
    return;
}
SessionRegistry::destroyAll();
$session = ['issuer' => 'https://idp', 'sub' => 'sub-alice', 'sid' => 's1', 'lifetime' => 600];
Backend::$answers['sso vpn_verdict'] = "ok alice\nlaptop-42";
VpnAuthorizer::grant('abc123', 'alice', '203.0.113.7', 'kc', $session);
$records = SessionRegistry::listActive();
eq([1, 'alice', 'kc', 'sub-alice'], [count($records), $records[0]['username'], $records[0]['provider'], $records[0]['sub']], 'the tunnel is recorded once');
Backend::$calls = [];
SessionRegistry::destroyAll();
eq([['sso vpn_kill', ['alice']], ['sso vpn_kill', ['laptop-42']]], Backend::$calls, 'under the names a revocation needs');

Backend::$answers['sso vpn_verdict'] = 'username mismatch';
throws(fn() => VpnAuthorizer::grant('abc123', 'alice', '203.0.113.7', 'kc', $session), 'username mismatch', 'a refused verdict');
eq([], SessionRegistry::listActive(), 'leaves no record');

unset(Backend::$answers['sso vpn_verdict']);
$dir = \OPNsense\SSO\StateDir::path('sessions');
rename($dir, $dir . '.aside');
file_put_contents($dir, ''); // in the way: nothing can be recorded, whoever runs this
Backend::$calls = [];
throws(fn() => VpnAuthorizer::grant('abc123', 'alice', '203.0.113.7', 'kc', $session), 'could not be recorded', 'a tunnel nothing can record is refused');
eq([['sso vpn_verdict', ['abc123', '0', '203.0.113.7', '', '']]], Backend::$calls, 'at once, and never authorized');
eq(count(Backend::$calls[0][1]), $takes('vpn_verdict'), 'with as many parameters as the action takes');
unlink($dir);
rename($dir . '.aside', $dir);
