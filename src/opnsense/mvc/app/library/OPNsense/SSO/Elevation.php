<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Config;

/**
 * Just-in-time elevation: groups an SSO account holds only for a while after a step-up.
 *
 * OPNsense decides what a page needs from group membership alone, on every request,
 * and offers no hook to ask for more on a given page. So the step-up is carried by the
 * groups themselves: the ones a provider marks as elevated (the ACL-bearing ones,
 * typically) are never granted by an ordinary login, only by a step-up login (a fresh
 * authentication, at the authentication context the provider requires -- MFA), and only
 * for so many minutes. The session sweeper then takes them away again.
 *
 * Membership belongs to the account, not to a browser: while elevated, every session
 * of that account has the group. The record is a stamp on the account, one value per
 * group, "<group>|<unix time it ends>".
 */
final class Elevation
{
    public const FIELD = 'sso_elevated';

    /**
     * The elevated groups of a provider, as configured ("admins, firewall-ops").
     *
     * @return array<string,bool> lower-cased group name => true
     */
    public static function groups(string $spec): array
    {
        $out = [];
        foreach (array_filter(array_map('trim', explode(',', $spec))) as $group) {
            $out[strtolower($group)] = true;
        }
        return $out;
    }

    /**
     * The elevations an account holds that have not ended yet.
     *
     * @return array<string,int> lower-cased group name => when it ends
     */
    public static function live(\SimpleXMLElement $user, int $now): array
    {
        $out = [];
        foreach (self::entries($user) as $group => $until) {
            if ($until > $now) {
                $out[$group] = $until;
            }
        }
        return $out;
    }

    /** Record (or extend) an elevation into one group. @return bool whether it changed */
    public static function grant(\SimpleXMLElement $user, string $group, int $until): bool
    {
        $group = strtolower($group);
        $current = self::entries($user)[$group] ?? null;
        if ($current === $until) {
            return false;
        }
        if ($current !== null) {
            AccountStamps::remove($user, self::FIELD, $group . '|' . $current);
        }
        AccountStamps::add($user, self::FIELD, $group . '|' . $until);
        return true;
    }

    /**
     * End every elevation that ran out: out of the group, off the record, into the
     * audit log. Run by the session sweeper.
     *
     * @return int elevations ended
     */
    public static function expire(?int $now = null): int
    {
        $now ??= time();
        return (int)ConfigLock::with(function () use ($now) {
            Config::getInstance()->forceReload();
            $root = Config::getInstance()->object();
            $ended = [];
            foreach ($root->system->user ?? [] as $user) {
                foreach (self::entries($user) as $group => $until) {
                    if ($until > $now) {
                        continue;
                    }
                    self::leave($root, (string)$user->uid, $group);
                    AccountStamps::remove($user, self::FIELD, $group . '|' . $until);
                    $ended[] = [(string)$user->name, $group];
                }
            }
            if ($ended === []) {
                return 0;
            }
            Config::getInstance()->save();
            foreach ($ended as [$username, $group]) {
                AuditLog::event('elevation_ended', ['user' => $username, 'group' => $group, 'ip' => '']);
                (new \OPNsense\Core\Backend())->configdpRun('auth user changed', [$username]);
            }
            return count($ended);
        });
    }

    /** @return array<string,int> lower-cased group => when it ends, whatever that is */
    private static function entries(\SimpleXMLElement $user): array
    {
        $out = [];
        foreach (AccountStamps::values($user, self::FIELD) as $value) {
            $parts = explode('|', $value, 2);
            if (count($parts) === 2 && $parts[0] !== '' && ctype_digit($parts[1])) {
                $out[strtolower($parts[0])] = (int)$parts[1];
            }
        }
        return $out;
    }

    /** Take the uid out of the group of that name, if it is in it. */
    private static function leave(\SimpleXMLElement $root, string $uid, string $group): void
    {
        foreach ($root->system->group ?? [] as $node) {
            if (strtolower((string)$node->name) !== $group) {
                continue;
            }
            $members = GroupMembers::uids($node);
            if (in_array($uid, $members, true)) {
                GroupMembers::set($node, array_values(array_diff($members, [$uid])));
            }
        }
    }
}
