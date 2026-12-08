<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/**
 * What a login endpoint does with someone who is already signed in.
 *
 * A WebGUI login link (a dashboard tile, say) opened by someone already signed in lands
 * where the login would have: the requested page, else the provider's default, else the
 * dashboard (ReturnUrl). VPN and portal logins, and anything that is not a top-level
 * navigation, are still refused -- those want a fresh ceremony, or are not the user
 * asking for anything.
 *
 * Shared by the OIDC, SAML and JWT controllers so the three stay in step.
 */
final class SignedInLogin
{
    /**
     * Where to send a signed-in user's login request, or null to refuse it.
     *
     * @param string $vpn the request's `vpn` parameter ('' when absent)
     * @param string $cp the request's `cp` parameter ('' when absent)
     * @param string $requested the request's `url` parameter ('' when absent)
     * @param callable():string $configuredDefault the provider's default landing; only
     *        called when the request is allowed through, and may throw when the provider
     *        is unknown (the dashboard is used then)
     */
    public static function landing(string $vpn, string $cp, string $requested, callable $configuredDefault): ?string
    {
        if ($vpn !== '' || $cp !== '' || !NavigationGuard::isNavigation()) {
            return null;
        }
        try {
            $default = (string)$configuredDefault();
        } catch (\RuntimeException $e) {
            $default = '';
        }
        return ReturnUrl::landing($requested, $default);
    }
}
