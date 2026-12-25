<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The dashboard reads the audit events back out of the log: the lines AuditLog writes
 * have to come back as the fields they were written with.
 */

use OPNsense\SSO\AuditLog;
use OPNsense\SSO\AuditSummary;

T::group('AuditSummary: the audit log read back');

$written = '';
AuditLog::$sink = function (int $priority, string $line) use (&$written) {
    $written = $line;
};
AuditLog::event('login_failure', ['provider' => 'Corp IdP', 'reason' => 'say "hi"', 'ip' => '198.51.100.4']);
AuditLog::$sink = null;

$header = fn(string $ts) => "<36>1 {$ts} OPNsense.internal audit 4242 - [meta sequenceId=\"9\"] ";
$parsed = AuditSummary::parse($header('2026-12-25T10:00:00+00:00') . $written);
eq('login_failure', $parsed['event'] ?? '', 'the event name');
eq(['provider' => 'Corp IdP', 'reason' => 'say "hi"', 'ip' => '198.51.100.4'], $parsed['fields'] ?? [], 'every field, quotes undone');
eq(strtotime('2026-12-25T10:00:00+00:00'), $parsed['time'] ?? 0, 'and the time of the syslog header');
eq(null, AuditSummary::parse($header('2026-12-25T10:00:00+00:00') . 'Successful login for user root'), 'a core line is not ours');

$dir = sys_get_temp_dir() . '/sso-audit-' . bin2hex(random_bytes(4));
mkdir($dir);
file_put_contents("$dir/audit_20261224.log", implode("\n", [
    $header('2026-12-24T09:00:00+00:00') . 'os-sso: event=login_failure ip=192.0.2.1',
    $header('2026-12-24T23:00:00+00:00') . 'os-sso: event=login_success user=alice',
]) . "\n");
file_put_contents("$dir/audit_20261225.log", implode("\n", [
    $header('2026-12-25T08:00:00+00:00') . 'os-sso: event=rate_limited ip=192.0.2.2',
    $header('2026-12-25T09:00:00+00:00') . 'sshd: Accepted publickey for vagrant',
]) . "\n");
$recent = AuditSummary::recent(
    ['login_failure', 'rate_limited'],
    strtotime('2026-12-24T12:00:00+00:00'),
    ["$dir/audit_20261224.log", "$dir/audit_20261225.log"]
);
eq(['rate_limited'], array_column($recent, 'event'), 'only the wanted events, only since the cut-off, newest first');
array_map('unlink', glob("$dir/*"));
rmdir($dir);
