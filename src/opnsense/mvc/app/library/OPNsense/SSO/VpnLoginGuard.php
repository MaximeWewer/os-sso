<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/**
 * A VPN login only goes to the IdP once the person in front of the browser has said
 * they started that VPN connection.
 *
 * The WEB_AUTH link a waiting OpenVPN client receives is all it takes to approve the
 * tunnel: whoever completes the login behind it lets the tunnel up. Someone holding a
 * valid client certificate could connect claiming another user's name and send them
 * the link ("please re-authenticate the VPN"); from the same public address -- an
 * office NAT, a shared wifi -- and with an IdP session already open, the victim's
 * click approved the stranger's tunnel without a single prompt. This page is that
 * prompt: it says a VPN client is waiting, from which address, and asks for a click
 * that posts back a per-session token, so the link alone no longer does it.
 */
final class VpnLoginGuard
{
    private const TOKEN_KEY = 'sso_vpn_confirm';
    /** Pending confirmations kept per browser session; older ones are dropped. */
    private const KEEP = 5;

    /**
     * Whether this request is the confirmation POST for VPN session $vpn.
     * Call with the native session started. A token is good once.
     */
    public static function confirmed(string $vpn): bool
    {
        if ($vpn === '' || ($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
            return false;
        }
        $tokens = is_array($_SESSION[self::TOKEN_KEY] ?? null) ? $_SESSION[self::TOKEN_KEY] : [];
        $expected = (string)($tokens[$vpn] ?? '');
        $given = (string)($_POST['vpn_token'] ?? '');
        if ($expected === '' || !hash_equals($expected, $given)) {
            return false;
        }
        unset($tokens[$vpn]);
        $_SESSION[self::TOKEN_KEY] = $tokens;
        return true;
    }

    /**
     * The confirmation page for VPN session $vpn, posting back to $action.
     * Mints the token into the session, so the caller must not close it beforehand.
     */
    public static function page(string $vpn, string $action, string $clientIp): string
    {
        $token = bin2hex(random_bytes(16));
        $tokens = is_array($_SESSION[self::TOKEN_KEY] ?? null) ? $_SESSION[self::TOKEN_KEY] : [];
        unset($tokens[$vpn]);
        $tokens[$vpn] = $token;
        $_SESSION[self::TOKEN_KEY] = array_slice($tokens, -self::KEEP, null, true);

        $e = fn(string $s) => htmlspecialchars($s, ENT_QUOTES);
        $title = $e(gettext('Connect the VPN'));
        $question = $e(gettext('Did you just start this VPN connection?'));
        $explain = $e(sprintf(
            gettext('A VPN client connecting from %s is waiting for a sign-in. Signing in lets it onto the '
                . 'network as you.'),
            $clientIp
        ));
        $warn = $e(gettext('If you did not start it yourself, just now, close this page: somebody may have '
            . 'sent you this link to get their connection approved.'));
        $button = $e(gettext('Yes, sign in and connect'));
        $a = $e($action);
        $t = $e($token);
        return "<!doctype html><html><head><meta charset='utf-8'><title>{$title}</title>"
            . "<style>body{font-family:sans-serif;text-align:center;margin:4em auto;max-width:36em}"
            . "button{font-size:15px;padding:8px 22px;cursor:pointer}</style>"
            . "</head><body><h2>{$question}</h2>"
            . "<p>{$explain}</p><p><strong>{$warn}</strong></p>"
            . "<form method='post' action='{$a}'>"
            . "<input type='hidden' name='vpn_token' value='{$t}'>"
            . "<button type='submit'>{$button}</button></form>"
            . "</body></html>";
    }
}
