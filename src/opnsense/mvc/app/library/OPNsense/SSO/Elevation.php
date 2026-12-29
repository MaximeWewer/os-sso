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
     * Every group some provider marks as elevated.
     *
     * A group is elevated for all of them: an account can be reached through several, and
     * the one that says nothing about the step-up would grant for good, with no MFA, what
     * the other grants for minutes.
     *
     * @return array<string,bool> lower-cased group name => true
     */
    public static function everywhere(): array
    {
        $out = [];
        foreach (Config::getInstance()->object()->system->authserver ?? [] as $server) {
            if (in_array((string)$server->type, ['oidc', 'saml'], true)) {
                $out += self::groups((string)($server->sso_elevated_groups ?? ''));
            }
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
            $root = Config::getInstance()->object();
            $ended = [];
            foreach ($root->system->user ?? [] as $user) {
                foreach (self::endExpired($root, $user, $now) as $group) {
                    $ended[] = [(string)$user->name, $group];
                }
            }
            if ($ended === []) {
                return 0;
            }
            Config::getInstance()->save();
            foreach ($ended as [$username, $group]) {
                self::auditExpired($username, $group);
                (new \OPNsense\Core\Backend())->configdpRun('auth user changed', [$username]);
            }
            return count($ended);
        });
    }

    /**
     * End the elevations of one account that ran out, during its login: a login must not
     * let it keep a group until the sweeper comes by, nor a step-up read the leftover
     * membership as one given by hand. The caller holds the lock and saves.
     *
     * @return bool whether any ended
     */
    public static function expireAtLogin(\SimpleXMLElement $user, int $now): bool
    {
        $root = $user->xpath('/opnsense')[0] ?? null;
        $ended = $root === null ? [] : self::endExpired($root, $user, $now);
        foreach ($ended as $group) {
            self::auditExpired((string)$user->name, $group);
        }
        return $ended !== [];
    }

    /** @return string[] the groups $user was taken out of, their elevation having ended */
    private static function endExpired(\SimpleXMLElement $root, \SimpleXMLElement $user, int $now): array
    {
        $ended = [];
        foreach (self::entries($user) as $group => $until) {
            if ($until > $now) {
                continue;
            }
            self::leave($root, (string)$user->uid, $group);
            AccountStamps::remove($user, self::FIELD, $group . '|' . $until);
            $ended[] = $group;
        }
        return $ended;
    }

    private static function auditExpired(string $username, string $group): void
    {
        AuditLog::event('elevation_ended', ['user' => $username, 'group' => $group, 'cause' => 'expired', 'ip' => '']);
    }

    /**
     * The providers a user can step up with: OIDC and SAML servers with elevated groups.
     *
     * @return array<int,array{name:string,type:string,groups:string[],minutes:int,url:string}>
     */
    public static function providers(): array
    {
        $out = [];
        foreach ((Config::getInstance()->object()->system->authserver ?? []) as $server) {
            $type = (string)$server->type;
            $groups = array_keys(self::groups((string)($server->sso_elevated_groups ?? '')));
            if (!in_array($type, ['oidc', 'saml'], true) || $groups === []) {
                continue;
            }
            $minutes = (int)($server->sso_elevation_minutes ?? 0);
            $out[] = [
                'name' => (string)$server->name,
                'type' => $type,
                'groups' => $groups,
                'minutes' => $minutes > 0 ? $minutes : StepUp::DEFAULT_MINUTES,
                'url' => '/api/sso/' . $type . '/login?' . http_build_query([
                    'provider' => (string)$server->name,
                    'stepup' => '1',
                    'url' => '/ui/sso/elevation',
                ]),
            ];
        }
        return $out;
    }

    /**
     * SSO accounts sitting in an elevated group with no elevation behind it: a membership
     * given by hand, or granted before os-sso recorded its grants. Nothing ends it, so the
     * step-up is no condition for them; the diagnostics page lists them for a review.
     *
     * @return array<int,array{group:string,accounts:string[]}>
     */
    public static function standing(): array
    {
        $root = Config::getInstance()->object();
        $elevated = self::everywhere();
        $out = [];
        foreach ($elevated === [] ? [] : ($root->system->group ?? []) as $group) {
            $name = strtolower((string)$group->name);
            if (!isset($elevated[$name])) {
                continue;
            }
            $accounts = [];
            foreach ($root->system->user ?? [] as $user) {
                if (
                    GroupMembers::contains($group, (string)$user->uid)
                    && AccountStamps::values($user, 'sso_subject') !== []
                    && !isset(self::entries($user)[$name])
                ) {
                    $accounts[] = (string)$user->name;
                }
            }
            if ($accounts !== []) {
                $out[] = ['group' => (string)$group->name, 'accounts' => $accounts];
            }
        }
        return $out;
    }

    /**
     * The live elevations of one account, for its own page.
     *
     * @return array<int,array{group:string,until:int}>
     */
    public static function of(string $username, int $now): array
    {
        $node = (new LocalAccountWriter())->findByName($username);
        $out = [];
        foreach ($node === null ? [] : self::live($node, $now) as $group => $until) {
            $out[] = ['group' => $group, 'until' => $until];
        }
        return $out;
    }

    /**
     * End an account's elevations now, at its own request -- what "sudo -k" is to sudo.
     *
     * @return int elevations ended
     */
    public static function drop(string $username): int
    {
        return (int)ConfigLock::with(function () use ($username) {
            $root = Config::getInstance()->object();
            $node = (new LocalAccountWriter())->findByName($username);
            if ($node === null) {
                return 0;
            }
            $ended = 0;
            foreach (self::entries($node) as $group => $until) {
                self::leave($root, (string)$node->uid, $group);
                AccountStamps::remove($node, self::FIELD, $group . '|' . $until);
                AuditLog::event('elevation_ended', ['user' => $username, 'group' => $group, 'cause' => 'user']);
                $ended++;
            }
            if ($ended > 0) {
                Config::getInstance()->save();
                (new \OPNsense\Core\Backend())->configdpRun('auth user changed', [$username]);
            }
            return $ended;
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
