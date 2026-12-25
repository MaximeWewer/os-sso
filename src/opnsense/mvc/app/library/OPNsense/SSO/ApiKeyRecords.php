<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/**
 * The API keys a token exchange handed out, so the sweeper can delete each when its
 * time is up. One record per key, 0600, named by a digest of the key; the secret is
 * never kept (core only has it crypt()ed anyway).
 */
final class ApiKeyRecords
{
    /** @return bool whether the record is on disk: a key nothing records is one nothing deletes */
    public static function add(string $username, string $key, string $provider, string $subject, int $expires): bool
    {
        try {
            $file = StateDir::path('api-keys') . '/' . hash('sha256', $key) . '.json';
        } catch (\RuntimeException $e) {
            return false;
        }
        $written = @file_put_contents($file, json_encode([
            'user' => $username,
            'key' => $key,
            'provider' => $provider,
            'subject' => $subject,
            'issued' => time(),
            'expires' => $expires,
        ]), LOCK_EX);
        if ($written === false) {
            return false;
        }
        @chmod($file, 0600);
        return true;
    }

    /**
     * Delete the keys whose time is up.
     *
     * @param callable|null $revoke fn(string $username, string $key): bool, core's by default
     * @return int keys deleted
     */
    public static function expire(?int $now = null, ?callable $revoke = null): int
    {
        $now ??= time();
        $revoke ??= [ApiKeys::class, 'revoke'];
        $ended = 0;
        foreach (self::all() as $file => $record) {
            if ((int)($record['expires'] ?? 0) > $now) {
                continue;
            }
            // Gone already (the operator deleted it, or the account) counts as done.
            $revoke((string)($record['user'] ?? ''), (string)($record['key'] ?? ''));
            @unlink($file);
            AuditLog::event('api_key_expired', [
                'user' => (string)($record['user'] ?? ''),
                'provider' => (string)($record['provider'] ?? ''),
                'ip' => '',
            ]);
            $ended++;
        }
        return $ended;
    }

    /** @return array<string,array> record file => record */
    public static function all(): array
    {
        try {
            $dir = StateDir::path('api-keys');
        } catch (\RuntimeException $e) {
            return [];
        }
        $out = [];
        foreach (glob($dir . '/*.json') ?: [] as $file) {
            $record = json_decode((string)@file_get_contents($file), true);
            if (is_array($record)) {
                $out[$file] = $record;
            }
        }
        return $out;
    }
}
