<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Config;

/**
 * When the API keys a token exchange handed out end, so the sweeper can delete each.
 *
 * Kept as a stamp on the account that owns the key ("<key>|<ends>|<provider>"), in the
 * same config.xml as the key itself: a key must never be somewhere its end is not. As a
 * file in the state directory, the end was lost to a restored configuration, to an HA
 * failover and to a wiped /var, and it named the account, so renaming the account left
 * the key valid for good. The secret is never kept (core only has it crypt()ed anyway).
 */
final class ApiKeyRecords
{
    public const FIELD = 'sso_api_key';

    /** Record a key on its account. Mutates the node only: the caller saves both at once. */
    public static function stamp(\SimpleXMLElement $user, string $key, string $provider, int $expires): void
    {
        AccountStamps::add($user, self::FIELD, $key . '|' . $expires . '|' . $provider);
    }

    /**
     * Delete the keys whose time is up.
     *
     * A key and its record go in one save: if that fails, both are still there for the
     * next run.
     *
     * @param callable|null $delete fn(string[] $keys): string[] the keys it took off
     *        their accounts, unsaved; core's user model by default
     * @return int keys deleted
     */
    public static function expire(?int $now = null, ?callable $delete = null): int
    {
        $now ??= time();
        $delete ??= [ApiKeys::class, 'remove'];
        $due = fn(array $records) => array_filter($records, fn($r) => $r['expires'] <= $now);
        // Asked without the lock first: this runs every ten minutes, mostly for nothing.
        Config::getInstance()->forceReload();
        if ($due(self::all()) === []) {
            return self::expireFiles($now, $delete);
        }
        $ended = (int)ConfigLock::with(function () use ($due, $delete) {
            $records = $due(self::all());
            $deleted = $delete(array_column($records, 'key'));
            foreach (Config::getInstance()->object()->system->user ?? [] as $user) {
                foreach ($records as $record) {
                    AccountStamps::remove($user, self::FIELD, $record['stamp']);
                }
            }
            Config::getInstance()->save();
            foreach ($records as $record) {
                self::audit($record, $deleted);
            }
            return count($deleted);
        });
        return $ended + self::expireFiles($now, $delete);
    }

    /** @return array<int,array{user:string,key:string,expires:int,provider:string,stamp:string}> */
    public static function all(): array
    {
        $out = [];
        foreach (Config::getInstance()->object()->system->user ?? [] as $user) {
            foreach (AccountStamps::values($user, self::FIELD) as $stamp) {
                [$key, $expires, $provider] = array_pad(explode('|', $stamp, 3), 3, '');
                $out[] = [
                    'user' => (string)$user->name,
                    'key' => $key,
                    // Unreadable is over: a key whose end nobody knows must not stay.
                    'expires' => ctype_digit($expires) ? (int)$expires : 0,
                    'provider' => $provider,
                    'stamp' => $stamp,
                ];
            }
        }
        return $out;
    }

    /**
     * The keys issued before the end moved to config.xml, a day at most after an upgrade:
     * one file each, dropped only once the key is gone.
     */
    private static function expireFiles(int $now, callable $delete): int
    {
        try {
            $dir = StateDir::path('api-keys');
        } catch (\RuntimeException $e) {
            return 0;
        }
        $ended = 0;
        foreach (glob($dir . '/*.json') ?: [] as $file) {
            $record = json_decode((string)@file_get_contents($file), true);
            if (!is_array($record) || (int)($record['expires'] ?? 0) > $now) {
                continue;
            }
            $record = ['user' => (string)($record['user'] ?? ''), 'key' => (string)($record['key'] ?? ''),
                'provider' => (string)($record['provider'] ?? '')];
            $deleted = ConfigLock::with(function () use ($delete, $record) {
                $deleted = $delete([$record['key']]);
                if ($deleted !== []) {
                    Config::getInstance()->save();
                }
                return $deleted;
            });
            @unlink($file);
            self::audit($record, $deleted);
            $ended += count($deleted);
        }
        return $ended;
    }

    /** One line per key deleted; one the operator deleted first has nothing to say. */
    private static function audit(array $record, array $deleted): void
    {
        if (in_array($record['key'], $deleted, true)) {
            AuditLog::event('api_key_expired', [
                'user' => $record['user'],
                'provider' => $record['provider'],
                'ip' => '',
            ]);
        }
    }
}
