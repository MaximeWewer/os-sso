<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The audit lines are what an operator alerts on: one line per event, a fixed shape a
 * decoder can rely on, and nothing an IdP claim can use to forge a second line.
 */

use OPNsense\SSO\AuditLog;

T::group('AuditLog: one parseable line per event');

$lines = [];
AuditLog::$sink = function (int $priority, string $line) use (&$lines) {
    $lines[] = [$priority, $line];
};
unset($_SERVER['REMOTE_ADDR']);

AuditLog::event('login_success', ['service' => 'webgui', 'provider' => 'kc', 'user' => 'alice']);
eq([LOG_NOTICE, 'os-sso: event=login_success service=webgui provider=kc user=alice'], $lines[0], 'plain tokens are written bare');

AuditLog::event('login_failure', ['provider' => 'Corp IdP', 'reason' => 'say "hi"\\now'], LOG_WARNING);
eq([LOG_WARNING, 'os-sso: event=login_failure provider="Corp IdP" reason="say \\"hi\\"\\\\now"'], $lines[1], 'anything else is quoted and escaped');

AuditLog::event('login_failure', ['user' => "alice\nos-sso: event=login_success user=root"]);
eq(1, substr_count($lines[2][1], "\n") + 1, 'a claim with a newline stays on one line');
truthy(str_contains($lines[2][1], 'user="alice os-sso: event=login_success user=root"'), 'and reads as the value it was');

AuditLog::event('x', ['empty' => '', 'none' => null, 'flag' => true]);
eq('os-sso: event=x flag=yes', $lines[3][1], 'empty values are left out, booleans spelled out');

$_SERVER['REMOTE_ADDR'] = '203.0.113.7';
AuditLog::event('login_success');
eq('os-sso: event=login_success ip=203.0.113.7', $lines[4][1], 'a web request carries its peer address');
unset($_SERVER['REMOTE_ADDR']);

AuditLog::event('x', ['reason' => str_repeat('a', 1000)]);
truthy(strlen($lines[5][1]) < 300, 'an oversized value is cut');

AuditLog::$sink = null;

T::group('AuditLog: every door reports its logins');

$lines = [];
AuditLog::$sink = function (int $priority, string $line) use (&$lines) {
    $lines[] = $line;
};
\OPNsense\SSO\VpnAuthorizer::authorize('abc123', 'alice', '203.0.113.7', 'kc');
eq(['os-sso: event=login_success service=vpn provider=kc user=alice ip=203.0.113.7'], $lines, 'a VPN login');
AuditLog::$sink = null;
