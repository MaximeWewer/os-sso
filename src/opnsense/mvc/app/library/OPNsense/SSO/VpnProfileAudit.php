<?php

declare(strict_types=1);

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Config;

/**
 * Who changed an OpenVPN web-auth profile, and what in it, for the audit log.
 *
 * The profiles go through core's grid helpers, which only leave a configuration
 * revision. This compares the saved profiles before and after one of them ran, so a
 * bulk toggle or delete is reported profile by profile.
 */
final class VpnProfileAudit
{
    /** @return array<string,array<string,string>> the saved profiles, by uuid */
    public static function snapshot(): array
    {
        $out = [];
        $root = Config::getInstance()->object();
        foreach ($root->xpath('/opnsense/OPNsense/SSO/settings/vpn/profiles/profile') ?: [] as $profile) {
            $fields = [];
            foreach ($profile->children() as $field) {
                $fields[$field->getName()] = trim((string)$field);
            }
            $out[(string)($profile->attributes()['uuid'] ?? '')] = $fields;
        }
        return $out;
    }

    /** Log what differs between two snapshots. */
    public static function report(array $before, array $after, string $by): void
    {
        foreach ($after as $uuid => $fields) {
            $old = $before[$uuid] ?? null;
            if ($old === null) {
                self::event('vpn_profile_added', $fields, [], $by);
                continue;
            }
            $changed = [];
            foreach (array_keys($old + $fields) as $name) {
                if (($old[$name] ?? '') !== ($fields[$name] ?? '')) {
                    $changed[] = $name;
                }
            }
            if ($changed !== []) {
                self::event('vpn_profile_changed', $fields, $changed, $by);
            }
        }
        foreach (array_diff_key($before, $after) as $fields) {
            self::event('vpn_profile_deleted', $fields, [], $by);
        }
    }

    private static function event(string $event, array $fields, array $changed, string $by): void
    {
        AuditLog::event($event, [
            'profile' => $fields['name'] ?? '',
            'enabled' => ($fields['enabled'] ?? '') === '1',
            'provider' => $fields['provider'] ?? '',
            'host' => $fields['host'] ?? '',
            'fields' => implode(',', $changed),
            'by' => $by,
        ], LOG_WARNING);
    }
}
