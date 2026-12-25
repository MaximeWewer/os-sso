<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * Disable the accounts os-sso created that nobody has signed in to for a while.
 *
 * Without SCIM, nothing tells the firewall that a person left: their account stays in
 * config.xml with its groups, and whatever else hangs off it (API keys, a VPN
 * client-specific override) stays usable. Revalidation only reaches sessions that are
 * open. A provider that sets "Disable accounts unused for" lets the sweeper switch off
 * the ones that have not come in through any SSO login for that many days.
 *
 * Deliberately narrow:
 *   - only accounts os-sso created at a login (sso_owned), never one an operator made
 *     or linked by hand, and never one with a local password of its own;
 *   - never a SCIM-provisioned account: there the directory decides;
 *   - only when every provider bound to the account asks for it (the largest of their
 *     limits applies), so one provider's policy cannot switch off the account another
 *     one still serves;
 *   - never on a CARP backup, whose record of logins is empty because the master took
 *     them all.
 *
 * The account is disabled, not deleted, with the same "os-sso disabled it" stamp as a
 * deprovisioning: if the person comes back and the IdP still lets them in, that login
 * enables it again, exactly as after a refused-login deprovisioning.
 */
final class InactiveAccounts
{
    public const MAX_DAYS = 3650;

    /** @var callable|null test seam: fn(): bool, "is this node a CARP backup?" */
    public static $isBackup = null;

    /** Field validator: empty or 0 (off), or a number of days. */
    public static function validateDays($value): array
    {
        $value = trim((string)$value);
        return $value === '' || (ctype_digit($value) && (int)$value <= self::MAX_DAYS)
            ? [] : [sprintf(gettext('Enter a number of days between 0 (off) and %d.'), self::MAX_DAYS)];
    }

    /**
     * The providers that disable unused accounts, and after how many days.
     *
     * @return array<string,int>
     */
    public static function policies(): array
    {
        $out = [];
        foreach ((Config::getInstance()->object()->system->authserver ?? []) as $server) {
            if (!in_array((string)$server->type, ['oidc', 'saml', 'jwt'], true)) {
                continue;
            }
            $days = (int)trim((string)($server->sso_inactive_days ?? ''));
            if ($days > 0) {
                $out[(string)$server->name] = min($days, self::MAX_DAYS);
            }
        }
        return $out;
    }

    /**
     * After how many days without a login this account is disabled; 0 when never.
     *
     * @param array<string,int> $policies from policies()
     */
    public static function limitFor(\SimpleXMLElement $node, array $policies, LocalAccountWriter $accounts): int
    {
        if ($policies === []
            || AccountStamps::value($node, 'sso_owned') !== '1'
            || AccountStamps::value($node, 'scim_ref') !== ''
            || AccountStamps::value($node, 'scim_provider') !== ''
            || $accounts->sharesUid($node)
            || $accounts->hasUsableLocalPassword($node)
        ) {
            return 0;
        }
        $limit = 0;
        $bound = 0;
        foreach ($accounts->subjectBindings($node) as $binding) {
            $provider = explode('|', $binding, 2)[0];
            if (!isset($policies[$provider])) {
                return 0; // a provider that does not ask for it still serves this account
            }
            $limit = max($limit, $policies[$provider]);
            $bound++;
        }
        return $bound > 0 ? $limit : 0;
    }

    /**
     * Disable what has been unused past its provider's limit.
     *
     * @return int how many accounts were disabled
     */
    public static function sweep(?int $now = null): int
    {
        $now ??= time();
        if (self::policies() === []) {
            return 0;
        }
        if (self::isBackup()) {
            return 0;
        }
        $disabled = (array)ConfigLock::with(function () use ($now) {
            $policies = self::policies();
            $accounts = new LocalAccountWriter();
            $watched = [];
            $limits = [];
            $existing = [];
            foreach ($accounts->users() as $node) {
                $existing[] = LastLogin::key($node);
                if (!empty((string)($node->disabled ?? ''))) {
                    continue;
                }
                $limit = self::limitFor($node, $policies, $accounts);
                if ($limit > 0) {
                    $watched[] = $node;
                    $limits[] = $limit;
                }
            }
            // An account with no record yet -- the feature just turned on, an account
            // created on the other HA node -- starts its clock now rather than reading
            // as unused since the beginning of time.
            LastLogin::seed($watched, array_filter($existing), $now);

            $out = [];
            foreach ($watched as $i => $node) {
                $last = LastLogin::of($node) ?? $now;
                if ($now - $last <= $limits[$i] * 86400) {
                    continue;
                }
                Deprovisioner::markDisabled($node);
                $out[] = [
                    'user' => (string)$node->name,
                    'provider' => implode(',', array_map(
                        fn($b) => explode('|', $b, 2)[0],
                        $accounts->subjectBindings($node)
                    )),
                    'last_login' => gmdate('Y-m-d', $last),
                    'days' => $limits[$i],
                ];
            }
            if ($out !== []) {
                Config::getInstance()->save();
            }
            return $out;
        });

        foreach ($disabled as $row) {
            (new Backend())->configdpRun('auth user changed', [$row['user']]);
            $ended = SessionRegistry::destroyWhere(
                fn(array $entry) => (string)($entry['username'] ?? '') === $row['user'],
                'inactive'
            );
            \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf(
                "os-sso: disabled local account '%s': no SSO login since %s (limit %d days)",
                $row['user'],
                $row['last_login'],
                $row['days']
            ));
            AuditLog::event('account_inactive_disabled', [
                'provider' => $row['provider'],
                'user' => $row['user'],
                'last_login' => $row['last_login'],
                'days' => (string)$row['days'],
                'sessions_ended' => $ended,
            ], LOG_WARNING);
        }
        return count($disabled);
    }

    /**
     * Whether this node is a CARP backup. A backup takes no logins, so its record says
     * everybody is inactive; and whatever it changed in the accounts would be undone by
     * the master's next sync anyway.
     */
    private static function isBackup(): bool
    {
        if (self::$isBackup !== null) {
            return (bool)(self::$isBackup)();
        }
        $out = @shell_exec('/sbin/ifconfig -a 2>/dev/null');
        return is_string($out) && preg_match('/^\s*carp: BACKUP\b/m', $out) === 1;
    }
}
