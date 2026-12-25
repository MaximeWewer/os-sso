<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/**
 * Security events, one line each, where an operator's tooling already looks.
 *
 * They go to the "audit" program on the auth facility, as core does for its own logins
 * (authgui.inc): that is the System ▸ Log Files ▸ Audit view, and the application a
 * remote syslog target or a Wazuh agent is pointed at. The plain "os-sso …" lines the
 * plugin writes elsewhere stay where they are, for troubleshooting; these are the ones
 * meant to be alerted on.
 *
 * The format is fixed so a decoder can be written once:
 *
 *   os-sso: event=<name> key=value key="value with spaces" …
 *
 * Event names are stable and lower_snake_case; values are stripped of control
 * characters (an IdP claim must not be able to forge a second log line) and quoted
 * when they hold anything beyond a plain token.
 */
final class AuditLog
{
    /** @var callable|null test seam: fn(int $priority, string $line) */
    public static $sink = null;

    /** Longest value written, so one oversized claim cannot flood the log. */
    private const MAX_VALUE = 256;

    /**
     * @param string $event stable event name (login_success, session_revoked, …)
     * @param array<string,scalar|null> $fields empty values are left out
     */
    public static function event(string $event, array $fields = [], int $priority = LOG_NOTICE): void
    {
        if (!array_key_exists('ip', $fields) && !empty($_SERVER['REMOTE_ADDR'])) {
            $fields['ip'] = (string)$_SERVER['REMOTE_ADDR'];
        }
        $line = 'os-sso: event=' . self::key($event);
        foreach ($fields as $name => $value) {
            if ($value === null || $value === '') {
                continue;
            }
            if (is_bool($value)) {
                $value = $value ? 'yes' : 'no';
            }
            $line .= ' ' . self::key((string)$name) . '=' . self::value((string)$value);
        }
        self::line($line, $priority);
    }

    /**
     * A line for the audit program as it is, for the one written in core's own words
     * ("Successful login for user ... via ..."), which tooling written for core's
     * logins matches on.
     */
    public static function line(string $line, int $priority = LOG_NOTICE): void
    {
        $line = (string)preg_replace('/[\x00-\x1f\x7f]/', ' ', $line);
        if (self::$sink !== null) {
            (self::$sink)($priority, $line);
            return;
        }
        // Through Syslog, never syslog(3) first: see there for the lines libc loses.
        if (!Syslog::send(LOG_AUTH, $priority, 'audit', $line)) {
            openlog('audit', LOG_ODELAY, LOG_AUTH);
            syslog($priority, $line);
            closelog();
        }
    }

    private static function key(string $name): string
    {
        $name = strtolower((string)preg_replace('/[^A-Za-z0-9_]/', '_', $name));
        return $name !== '' ? $name : 'unknown';
    }

    private static function value(string $value): string
    {
        $value = (string)preg_replace('/[\x00-\x1f\x7f]/', ' ', $value);
        if (strlen($value) > self::MAX_VALUE) {
            $value = mb_strcut($value, 0, self::MAX_VALUE, 'UTF-8') . '…';
        }
        if (preg_match('#^[A-Za-z0-9._:@/+\-]+$#', $value)) {
            return $value;
        }
        return '"' . str_replace(['\\', '"'], ['\\\\', '\\"'], $value) . '"';
    }
}
