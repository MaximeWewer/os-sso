<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/**
 * When each account last came in through an SSO login.
 *
 * Kept in a state file and not in config.xml on purpose. Every config.xml save is a
 * revision in System ▸ Configuration ▸ History, and the history keeps a fixed number of
 * them: a stamp written on each login would fill it with "user logged in" entries in a
 * day and push out the changes an operator actually wants to be able to roll back.
 *
 * Keyed by the account's uuid, which neither a rename nor core reusing a deleted
 * account's uid changes. The file is not carried by the HA sync; InactiveAccounts
 * accounts for that (it never acts on a CARP backup, and starts the clock of an account
 * it finds no record for instead of reading it as never used).
 */
final class LastLogin
{
    /** A login within this many seconds of the recorded one does not rewrite the file. */
    private const RESOLUTION = 3600;

    /** @var string|null test seam */
    public static ?string $file = null;

    /** Record a login now. Never throws: a login must not fail on its bookkeeping. */
    public static function touch(\SimpleXMLElement $node, ?int $now = null): void
    {
        $now ??= time();
        $key = self::key($node);
        if ($key === '') {
            return;
        }
        try {
            self::update(function (array $all) use ($key, $now) {
                if (($all[$key] ?? 0) > $now - self::RESOLUTION) {
                    return null; // recent enough: leave the file alone
                }
                $all[$key] = $now;
                return $all;
            });
        } catch (\Throwable $e) {
            \OPNsense\SSO\Syslog::write(LOG_WARNING, 'os-sso: could not record the last login: ' . $e->getMessage());
        }
    }

    /** Last recorded login of the account, null when there is none. */
    public static function of(\SimpleXMLElement $node): ?int
    {
        $key = self::key($node);
        $all = self::read();
        return $key !== '' && isset($all[$key]) ? (int)$all[$key] : null;
    }

    /**
     * Start the clock of accounts that have no record yet, and drop the records of
     * accounts that are gone.
     *
     * @param \SimpleXMLElement[] $watched accounts whose clock should run
     * @param string[] $existing keys of every account that still exists
     */
    public static function seed(array $watched, array $existing, int $now): void
    {
        self::update(function (array $all) use ($watched, $existing, $now) {
            $before = $all;
            $all = array_intersect_key($all, array_flip($existing));
            foreach ($watched as $node) {
                $key = self::key($node);
                if ($key !== '' && !isset($all[$key])) {
                    $all[$key] = $now;
                }
            }
            return $all === $before ? null : $all;
        });
    }

    /** The key an account is recorded under: its uuid, else its uid. */
    public static function key(\SimpleXMLElement $node): string
    {
        $uuid = (string)($node->attributes()['uuid'] ?? '');
        if ($uuid !== '') {
            return $uuid;
        }
        $uid = trim((string)($node->uid ?? ''));
        return $uid !== '' ? 'uid:' . $uid : '';
    }

    /** @return array<string,int> */
    private static function read(): array
    {
        $file = self::path();
        if ($file === null || !is_file($file)) {
            return [];
        }
        $data = json_decode((string)@file_get_contents($file), true);
        return is_array($data) ? array_map('intval', $data) : [];
    }

    /**
     * Read-modify-write under an exclusive lock. $change returns the new map, or null
     * to leave the file as it is.
     */
    private static function update(callable $change): void
    {
        $file = self::path();
        if ($file === null) {
            return;
        }
        $fp = @fopen($file, 'c+');
        if ($fp === false) {
            throw new \RuntimeException('cannot open ' . $file);
        }
        @chmod($file, 0600);
        try {
            flock($fp, LOCK_EX);
            $data = json_decode((string)stream_get_contents($fp), true);
            $next = $change(is_array($data) ? array_map('intval', $data) : []);
            if ($next !== null) {
                ftruncate($fp, 0);
                rewind($fp);
                fwrite($fp, (string)json_encode($next));
                fflush($fp);
            }
        } finally {
            flock($fp, LOCK_UN);
            fclose($fp);
        }
    }

    private static function path(): ?string
    {
        if (self::$file !== null) {
            return self::$file;
        }
        try {
            return StateDir::path('run') . '/last-login.json';
        } catch (\RuntimeException $e) {
            return null;
        }
    }
}
