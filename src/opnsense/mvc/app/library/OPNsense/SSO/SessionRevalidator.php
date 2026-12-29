<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Auth\AuthenticationFactory;
use OPNsense\SSO\Protocol\OidcErrorResponse;
use OPNsense\SSO\Protocol\OidcProtocol;

/**
 * Keep asking the IdP whether it still stands behind the sessions it opened.
 *
 * A login is the only moment the IdP is consulted; afterwards a disabled account, an
 * ended IdP session or a revoked group changes nothing here until the session times
 * out -- unless the IdP says so through a back-channel logout or SCIM, which not every
 * IdP does and not every network lets through. A refresh token is the question the
 * firewall can ask on its own: every few minutes, from the session sweeper.
 *
 * - The IdP refuses the refresh (invalid_grant): the session or the account is gone
 *   there, and the access goes too.
 * - It answers with an identity that names another subject, or that lost every group
 *   the provider requires: the access goes.
 * - It cannot be asked (down, unreachable, misconfigured): nothing is taken from
 *   anyone, the failure is logged, and the next sweep asks again. An IdP outage must
 *   not log every administrator out of the firewall they need to fix it from.
 */
final class SessionRevalidator
{
    /**
     * Seconds a run may lose to one provider's failures before it leaves that provider's
     * other sessions for the next. An IdP that hangs costs a timeout per question, and
     * the sweeper has more to do after this, every ten minutes.
     */
    private const MAX_LOST = 5;

    /**
     * @param callable|null $serverFor fn(string $provider): ?array{object, object} the
     *        auth server and a protocol with refresh(), null for one that does not
     *        revalidate (gone, not OIDC); the configured servers when null
     * @param callable|null $clock fn(): float, for how long an answer took
     * @return array{asked:int,revoked:int,failed:int}
     */
    public static function run(?callable $serverFor = null, ?int $now = null, ?callable $clock = null): array
    {
        $now ??= time();
        $serverFor ??= [self::class, 'server'];
        $clock ??= static fn(): float => microtime(true);
        $stats = ['asked' => 0, 'revoked' => 0, 'failed' => 0];

        // One run at a time: a rotated refresh token used twice reads to the IdP as a
        // stolen one, and it then revokes the whole session.
        try {
            $lock = @fopen(StateDir::path('sessions') . '/revalidate.lock', 'c');
        } catch (\RuntimeException $e) {
            return $stats;
        }
        if ($lock === false || !flock($lock, LOCK_EX | LOCK_NB)) {
            return $stats;
        }

        $servers = [];
        $failures = [];
        $lost = [];
        try {
            foreach (SessionRegistry::refreshable() as $id => $entry) {
                $provider = (string)($entry['provider'] ?? '');
                if (!array_key_exists($provider, $servers)) {
                    $servers[$provider] = $serverFor($provider);
                }
                if ($servers[$provider] === null) {
                    continue;
                }
                [$auth, $protocol] = $servers[$provider];
                $every = (int)($auth->ssoRevalidateMinutes ?? 0) * 60;
                $refresh = (array)$entry['refresh'];
                if ($every <= 0 || $now - (int)($refresh['checked'] ?? 0) < $every) {
                    continue;
                }
                if (($lost[$provider] ?? 0) >= self::MAX_LOST) {
                    self::failure($failures, $provider, $failures[$provider][1]);
                    $stats['failed']++;
                    continue;
                }
                $stats['asked']++;
                $started = $clock();
                $cause = self::ask($auth, $protocol, $id, $entry, $refresh, $now, $failures);
                if ($cause === null) {
                    continue;
                }
                if ($cause === 'failed') {
                    $stats['failed']++;
                    $lost[$provider] = ($lost[$provider] ?? 0) + $clock() - $started;
                } elseif (SessionRegistry::destroyById($id, $cause) > 0) {
                    $stats['revoked']++;
                }
            }
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }

        foreach ($failures as $provider => [$count, $error]) {
            \OPNsense\SSO\Syslog::write(LOG_WARNING, sprintf(
                "os-sso: could not revalidate %d session(s) with '%s': %s",
                $count,
                $provider,
                $error
            ));
            AuditLog::event('revalidation_failed', [
                'provider' => $provider,
                'sessions' => $count,
                'error' => $error,
                'ip' => '',
            ], LOG_WARNING);
        }
        return $stats;
    }

    /**
     * Ask about one session.
     *
     * @return string|null the cause to revoke it with, 'failed' when the IdP could not
     *         be asked, null when it still stands behind it
     */
    private static function ask(
        object $auth,
        object $protocol,
        string $id,
        array $entry,
        array $refresh,
        int $now,
        array &$failures
    ): ?string {
        $provider = (string)($entry['provider'] ?? '');
        try {
            $answer = $protocol->refresh((string)$refresh['token'], (string)($refresh['dpop'] ?? ''));
        } catch (OidcErrorResponse $e) {
            if ($e->error === 'invalid_grant') {
                return 'idp_revoked';
            }
            // invalid_client and the like say the firewall's own setup is wrong, not
            // that the user lost anything.
            self::failure($failures, $provider, $e->getMessage());
            return 'failed';
        } catch (\Throwable $e) {
            self::failure($failures, $provider, $e->getMessage());
            return 'failed';
        }

        $identity = $answer['identity'] ?? null;
        if ($identity instanceof NormalizedIdentity) {
            if (!hash_equals((string)($entry['sub'] ?? ''), $identity->subject)) {
                return 'idp_subject_changed';
            }
            try {
                AccessPolicy::assert((array)($auth->ssoRequiredGroups ?? []), $identity);
            } catch (GroupsUnknown $e) {
                // Half an answer. The refresh token may have been rotated: keep it, or the
                // next run would read as a refusal.
                self::failure($failures, $provider, $e->getMessage());
                self::keep($id, $answer, $refresh, (int)($refresh['checked'] ?? 0), $entry);
                return 'failed';
            } catch (\RuntimeException $e) {
                return 'idp_access_lost';
            }
        }
        if ($identity === null && ($answer['error'] ?? '') !== '') {
            // The token was renewed but nobody said who for, nor in which groups. Same as
            // above: keep the token, ask again next run, and say so.
            self::failure($failures, $provider, (string)$answer['error']);
            self::keep($id, $answer, $refresh, (int)($refresh['checked'] ?? 0), $entry);
            return 'failed';
        }
        self::keep($id, $answer, $refresh, $now, $entry);
        return null;
    }

    /** Keep the token the IdP answered with, and when it last vouched for the session. */
    private static function keep(string $id, array $answer, array $refresh, int $checked, array $entry): void
    {
        $kept = SessionRegistry::keepRefresh($id, [
            'token' => (string)$answer['refresh_token'],
            'dpop' => (string)($refresh['dpop'] ?? ''),
            'checked' => $checked,
        ]);
        if (!$kept) {
            // The session ended meanwhile, or its record cannot be written: with a
            // rotated token, the next sweep would read as a refusal. Say which.
            \OPNsense\SSO\Syslog::write(LOG_WARNING, sprintf(
                "os-sso: revalidated a session of '%s' but could not keep its new refresh token",
                (string)($entry['username'] ?? '')
            ));
        }
    }

    private static function failure(array &$failures, string $provider, string $error): void
    {
        $failures[$provider] = [($failures[$provider][0] ?? 0) + 1, $error];
    }

    /** The configured OIDC server of that name, and its protocol; null otherwise. */
    private static function server(string $provider): ?array
    {
        try {
            $auth = (new AuthenticationFactory())->get($provider);
            if ($auth === null || $auth->getType() !== 'oidc' || (int)($auth->ssoRevalidateMinutes ?? 0) <= 0) {
                return null;
            }
            // No login is started from here: the redirect URI does not matter.
            return [$auth, OidcProtocol::forServer($provider, $auth, '')];
        } catch (\Throwable $e) {
            \OPNsense\SSO\Syslog::write(LOG_WARNING, sprintf("os-sso: cannot revalidate with '%s': %s", $provider, $e->getMessage()));
            return null;
        }
    }
}
