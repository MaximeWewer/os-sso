<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/**
 * Every line os-sso writes to syslog goes through here, not through syslog(3).
 *
 * libc connects a fresh socket around each openlog()/closelog(), and syslog-ng on
 * OPNsense loses datagrams sent on a socket connected right after another from the
 * same process. A request writes several lines in a row -- core's "changed
 * configuration", the "Successful login" line, our events, our own troubleshooting
 * lines -- and only the first reliably reached the log. Datagrams addressed with
 * sendto() on one unconnected socket all arrive, whatever was written just before.
 * The format is the RFC 5424 one libc writes.
 *
 * write() is for the plain "os-sso ..." troubleshooting lines: always program
 * "os-sso" on the user facility, so they land in the system log whichever process
 * wrote them and whatever openlog() ran before (they used to go to the audit log or
 * the system log depending on that). Security events go through AuditLog.
 */
final class Syslog
{
    private const SOCKET = '/var/run/log';

    /** @var \Socket|false|null one unconnected socket for the whole process */
    private static $socket = null;

    /** A troubleshooting line; the message keeps its own "os-sso ..." prefix. */
    public static function write(int $priority, string $message): void
    {
        if (!self::send(LOG_USER, $priority, 'os-sso', $message)) {
            syslog($priority, $message);
        }
    }

    /**
     * One datagram to the log daemon. False when it could not be handed over, so the
     * caller can fall back to syslog(3) (no daemon socket, as in the unit suite).
     */
    public static function send(int $facility, int $priority, string $program, string $message): bool
    {
        if (self::$socket === null) {
            self::$socket = false;
            if (function_exists('socket_create') && file_exists(self::SOCKET)) {
                $socket = @socket_create(AF_UNIX, SOCK_DGRAM, 0);
                if ($socket !== false) {
                    self::$socket = $socket; // never connected: see above
                }
            }
        }
        if (self::$socket === false) {
            return false;
        }
        $now = microtime(true);
        $datagram = sprintf(
            '<%d>1 %s.%06d+00:00 %s %s %d - - %s',
            $facility | ($priority & 7),
            gmdate('Y-m-d\TH:i:s', (int)$now),
            (int)(($now - floor($now)) * 1000000),
            gethostname() ?: '-',
            $program,
            getmypid(),
            (string)preg_replace('/[\x00-\x1f\x7f]/', ' ', $message)
        );
        if (@socket_sendto(self::$socket, $datagram, strlen($datagram), 0, self::SOCKET) === strlen($datagram)) {
            return true;
        }
        // The daemon is restarting or the socket broke: a new one at the next line.
        @socket_close(self::$socket);
        self::$socket = null;
        return false;
    }
}
