<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/**
 * Reads the audit events AuditLog wrote back out of the audit log, for the dashboard.
 *
 * The log is the record: keeping a second copy of the failures somewhere else would be
 * one more store to size, lock and expire, and one that could disagree with what the
 * operator's syslog server received. Only the tail of the two newest files is read --
 * the dashboard asks about the last day, and a busy day's file must not be read whole
 * on every widget refresh.
 */
final class AuditSummary
{
    public const LOG_DIR = '/var/log/audit';

    /** Bytes read from the end of each file. */
    private const TAIL_BYTES = 1048576;

    /**
     * Events of the given names newer than $since, newest first.
     *
     * @param string[] $events event names to keep
     * @param string[]|null $files log files, oldest first (default: the two newest)
     * @return array<int,array{time:int,event:string,fields:array<string,string>}>
     */
    public static function recent(array $events, int $since, ?array $files = null): array
    {
        $files ??= self::logFiles();
        $wanted = array_flip($events);
        $found = [];
        foreach ($files as $file) {
            foreach (self::tail($file) as $line) {
                $event = self::parse($line);
                if ($event === null || !isset($wanted[$event['event']]) || $event['time'] < $since) {
                    continue;
                }
                $found[] = $event;
            }
        }
        usort($found, fn($a, $b) => $b['time'] <=> $a['time']);
        return $found;
    }

    /**
     * One audit line, or null when it is not one of ours.
     *
     * The syslog header is RFC 5424 as OPNsense writes it:
     *   <38>1 2026-12-25T11:29:44+00:00 host audit 1234 - [meta sequenceId="1"] os-sso: event=…
     *
     * @return array{time:int,event:string,fields:array<string,string>}|null
     */
    public static function parse(string $line): ?array
    {
        $at = strpos($line, ' os-sso: event=');
        if ($at === false) {
            return null;
        }
        $parts = explode(' ', $line, 3);
        $time = isset($parts[1]) ? strtotime($parts[1]) : false;
        if ($time === false) {
            return null;
        }
        $fields = [];
        preg_match_all('/(\w+)=("(?:[^"\\\\]|\\\\.)*"|\S+)/', substr($line, $at + 9), $m, PREG_SET_ORDER);
        foreach ($m as [, $key, $value]) {
            if ($value !== '' && $value[0] === '"') {
                $value = stripcslashes(substr($value, 1, -1));
            }
            $fields[$key] = $value;
        }
        $event = $fields['event'] ?? '';
        unset($fields['event']);
        return $event === '' ? null : ['time' => $time, 'event' => $event, 'fields' => $fields];
    }

    /** @return string[] the two newest dated audit files, oldest first */
    private static function logFiles(): array
    {
        $files = glob(self::LOG_DIR . '/audit_*.log') ?: [];
        sort($files);
        return array_slice($files, -2);
    }

    /** @return string[] the complete lines in the last TAIL_BYTES of $file */
    private static function tail(string $file): array
    {
        $fp = @fopen($file, 'r');
        if ($fp === false) {
            return [];
        }
        $size = (int)(fstat($fp)['size'] ?? 0);
        $offset = max(0, $size - self::TAIL_BYTES);
        fseek($fp, $offset);
        $data = (string)stream_get_contents($fp);
        fclose($fp);
        $lines = explode("\n", $data);
        if ($offset > 0) {
            array_shift($lines); // cut mid-line
        }
        return array_filter($lines, fn($l) => $l !== '');
    }
}
