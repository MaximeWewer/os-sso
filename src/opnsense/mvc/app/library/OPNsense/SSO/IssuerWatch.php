<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Config;

/**
 * Says when a server that accounts are bound to starts answering for another IdP.
 *
 * A binding is "<server name>|<subject>", and a subject only means something at the IdP
 * that issued it. Point the server at another one -- or delete it and add another under
 * its name -- and every link is read as that IdP's: whoever it gives the same subject to
 * gets the account. That is wanted when an IdP merely moves to another address, so nothing
 * is refused; but it has to be somebody's decision, so the audit log says it, once.
 */
final class IssuerWatch
{
    /** What names the IdP, per server type, the most telling first. */
    private const FIELDS = [
        'oidc' => ['sso_issuer'],
        'saml' => ['sso_idp_entity_id', 'sso_idp_metadata_url'],
        'jwt' => ['sso_jwt_issuer', 'sso_jwt_jwks_url'],
    ];

    /** @return int changes reported */
    public static function run(): int
    {
        try {
            $file = StateDir::path('run') . '/provider-issuers.json';
        } catch (\RuntimeException $e) {
            return 0;
        }
        $known = json_decode((string)@file_get_contents($file), true);
        $known = is_array($known) ? $known : [];
        $links = self::links();
        // A server that is gone is remembered while accounts are still bound to its name.
        $next = array_intersect_key($known, $links);
        $reported = 0;
        foreach (Config::getInstance()->object()->system->authserver ?? [] as $server) {
            $type = (string)$server->type;
            $name = (string)$server->name;
            if (!isset(self::FIELDS[$type])) {
                continue;
            }
            $is = [];
            foreach (self::FIELDS[$type] as $field) {
                $is[$field] = rtrim(trim((string)($server->{$field} ?? '')), '/');
            }
            $is = array_filter($is, fn($value) => $value !== '');
            if ($is === []) {
                continue; // half configured: keep what was known
            }
            $was = is_array($known[$name] ?? null) ? $known[$name] : [];
            if ($was !== [] && !empty($links[$name]) && self::differs($was, $is)) {
                AuditLog::event('provider_issuer_changed', [
                    'provider' => $name,
                    'old' => (string)reset($was),
                    'new' => (string)reset($is),
                    'links' => (string)$links[$name],
                ], LOG_WARNING);
                $reported++;
            }
            $next[$name] = $is;
        }
        if ($next !== $known) {
            @file_put_contents($file, json_encode($next), LOCK_EX);
            @chmod($file, 0600);
        }
        return $reported;
    }

    /** Compared on the first thing both name, so that filling in one more is no change. */
    private static function differs(array $was, array $is): bool
    {
        foreach ($is as $field => $value) {
            if (isset($was[$field])) {
                return $was[$field] !== $value;
            }
        }
        return true;
    }

    /** @return array<string,int> server name => accounts bound to it */
    private static function links(): array
    {
        $links = [];
        foreach (Config::getInstance()->object()->system->user ?? [] as $user) {
            foreach (AccountStamps::values($user, 'sso_subject') as $binding) {
                $name = explode('|', $binding, 2)[0];
                $links[$name] = ($links[$name] ?? 0) + 1;
            }
        }
        return $links;
    }
}
