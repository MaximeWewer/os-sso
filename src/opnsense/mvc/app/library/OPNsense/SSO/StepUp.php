<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Config;

/**
 * A step-up login: a fresh authentication at the context the provider requires (MFA),
 * which grants the provider's elevated groups for a while (Elevation).
 *
 * Shared by the OIDC and SAML controllers. The protocols do the verifying: a step-up
 * asks for, and then requires, the configured authentication context (acr_values and
 * the acr claim; RequestedAuthnContext and the AuthnContextClassRef) and an
 * authentication no older than MAX_AGE (max_age and auth_time; ForceAuthn).
 */
final class StepUp
{
    /** How recent the authentication behind a step-up must be (seconds). */
    public const MAX_AGE = 300;

    /** Elevation length when the provider leaves it empty (minutes). */
    public const DEFAULT_MINUTES = 15;

    /** Whether the provider has anything to elevate into. */
    public static function enabled(object $auth): bool
    {
        return Elevation::groups((string)($auth->ssoElevatedGroups ?? '')) !== [];
    }

    /**
     * @throws \RuntimeException when the provider has nothing to elevate into, or the
     *         step-up is asked for anywhere but the WebGUI
     */
    public static function assertAllowed(object $auth, string $vpn, string $cp): void
    {
        if (!self::enabled($auth)) {
            throw new \RuntimeException('SSO: this provider has no elevated groups to step up into');
        }
        if ($vpn !== '' || $cp !== '') {
            throw new \RuntimeException('SSO: a step-up is for the WebGUI only');
        }
    }

    /** When an elevation granted now ends. */
    public static function until(object $auth, int $now): int
    {
        $minutes = (int)($auth->ssoElevationMinutes ?? 0);
        return $now + 60 * ($minutes > 0 ? $minutes : self::DEFAULT_MINUTES);
    }

    /**
     * The protocol settings a step-up overrides: the provider's step-up context when it
     * names one (its ordinary required context otherwise), and a recent authentication.
     */
    public static function protocolOverrides(object $auth): array
    {
        $acr = array_values(array_filter(array_map('trim', (array)($auth->ssoStepupAcr ?? []))));
        return ($acr !== [] ? ['required_acr' => $acr] : []) + ['max_age' => self::MAX_AGE, 'force_authn' => true];
    }

    /**
     * The group mapper of a login: elevating when it is a step-up, and then only the
     * account that started it.
     */
    public static function mapper(object $auth, bool $stepUp, int $now, string $startedBy = ''): GroupMapper
    {
        $own = Elevation::groups((string)($auth->ssoElevatedGroups ?? ''));
        return new GroupMapper(
            GroupMapper::parseMap((string)($auth->ssoGroupMap ?? '')),
            (bool)($auth->ssoGroupSync ?? false),
            $own + Elevation::everywhere(),
            $stepUp ? self::until($auth, $now) : 0,
            $stepUp ? $startedBy : '',
            $own
        );
    }

    /**
     * A step-up elevates the account that asked for it, not whichever one the IdP
     * session happens to hold.
     *
     * @param string $expected the account signed in when the step-up began, '' if none
     */
    public static function assertSameAccount(string $expected, string $resolved): void
    {
        if ($expected !== '' && $expected !== $resolved) {
            throw new \RuntimeException(sprintf(
                "SSO: the step-up was started by '%s' but the IdP signed in '%s'",
                preg_replace('/[^\x20-\x7e]/', '', $expected),
                preg_replace('/[^\x20-\x7e]/', '', $resolved)
            ));
        }
    }

    /** Write the elevation into the audit log, naming the groups it actually granted. */
    public static function audit(string $username, string $provider, int $until): void
    {
        Config::getInstance()->forceReload();
        $node = (new LocalAccountWriter())->findByName($username);
        $groups = $node === null ? [] : array_keys(array_filter(
            Elevation::live($node, 0),
            fn($end) => $end === $until
        ));
        AuditLog::event('elevation_granted', [
            'user' => $username,
            'provider' => $provider,
            'groups' => implode(',', $groups),
            'until' => gmdate('Y-m-d\TH:i:s\Z', $until),
        ], LOG_WARNING);
    }
}
