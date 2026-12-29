<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Backend;

/**
 * Authorizes an OpenVPN deferred web-auth attempt, shared by the OIDC and SAML
 * controllers. OpenVPN's control file is root-owned while the WebGUI runs as www,
 * so the privileged write is delegated to configd (vpn_verdict.sh, root). The
 * auth-user-pass-verify script stored the {sid -> control file} mapping; the
 * verdict script resolves and consumes it (single use).
 */
final class VpnAuthorizer
{
    /**
     * Bring the tunnel up with a record of it on disk, or not at all.
     *
     * A tunnel nothing recorded is one no logout, SCIM deactivation, lifetime or
     * administrator can end. Its common name is only known from the verdict, so the
     * record is written first and completed after.
     *
     * @param array $session issuer, sub, sid, lifetime and what a revalidation needs
     *        (SessionRegistry::recordGrant)
     * @throws \RuntimeException as authorize(), and when the tunnel cannot be recorded
     */
    public static function grant(string $vpn, string $username, string $ip, string $provider, array $session): void
    {
        $record = SessionRegistry::openGrant([
            'kind' => SessionRegistry::VPN,
            'username' => $username,
            'provider' => $provider,
        ] + $session);
        if ($record === null) {
            self::deny($vpn, $ip);
            throw new \RuntimeException('VPN authorization refused: the tunnel could not be recorded');
        }
        try {
            $commonName = self::authorize($vpn, $username, $ip, $provider);
        } catch (\Throwable $e) {
            SessionRegistry::dropGrant($record);
            throw $e;
        }
        if (!SessionRegistry::completeGrant($record, ['vpn_cn' => $commonName])) {
            foreach (array_filter(explode("\n", $commonName)) as $name) {
                (new Backend())->configdpRun('sso vpn_kill', [$name]);
            }
            throw new \RuntimeException('VPN authorization taken back: the tunnel could not be recorded');
        }
    }

    /** Refuse the tunnel now, rather than let the client wait for the timeout. */
    public static function deny(string $vpn, string $ip): void
    {
        $sid = preg_replace('/[^a-f0-9]/', '', $vpn);
        (new Backend())->configdpRun('sso vpn_verdict', [$sid, '0', $ip, '', '']);
    }

    /**
     * @param string $vpn one-time VPN session id (hex)
     * @param string $username verified local username (for audit)
     * @param string $browserIp source IP of the browser completing the SSO login;
     *               must match the VPN client's IP (enforced by vpn_verdict.sh)
     * @param string $provider the provider the login was completed at; must be the one
     *               the VPN profile sent the client to (enforced by vpn_verdict.sh)
     * @return string the common name OpenVPN knows this tunnel by -- the username the
     *         client sent, which is the only handle a later revocation can kill it with
     *         ('' when the client sent none)
     * @throws \RuntimeException on an unknown session, ip mismatch, or failed write
     */
    public static function authorize(string $vpn, string $username, string $browserIp, string $provider): string
    {
        $sid = preg_replace('/[^a-f0-9]/', '', $vpn);
        if ($sid === '') {
            throw new \RuntimeException('invalid VPN session');
        }
        $ip = preg_replace('/[^0-9a-fA-F.:]/', '', $browserIp);
        // The account that actually signed in, so the verdict script can log it next to
        // the username the client asked for -- and refuse the two differing when the
        // operator enabled that. Reduced to the local-account charset: this crosses
        // configd into a positional shell argument.
        $user = preg_replace('/[^A-Za-z0-9._%+@\- ]/', '', $username);
        $out = trim((string)(new Backend())->configdpRun(
            'sso vpn_verdict',
            [$sid, '1', $ip, $user, self::providerSum($provider)]
        ));
        // "ok", or "ok <name the client sent>", then the certificate's common name on a
        // line of its own when it differs: the tunnel goes by one of the two (by the
        // first with username-as-common-name), so a revocation kills both.
        $lines = array_map('trim', explode("\n", $out));
        $parts = explode(' ', (string)array_shift($lines), 2);
        if (($parts[0] ?? '') !== 'ok') {
            throw new \RuntimeException('VPN authorization failed: ' . $out);
        }
        \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf("os-sso vpn: authorized tunnel for '%s' from %s", $username, $ip));
        AuditLog::event('login_success', [
            'service' => 'vpn',
            'provider' => $provider,
            'user' => $username,
            'ip' => $ip,
        ]);
        $names = array_merge([trim($parts[1] ?? '')], $lines);
        return implode("\n", array_values(array_unique(array_filter($names, fn($n) => $n !== ''))));
    }

    /** Minimal "close this window" page shown to the VPN client's browser. */
    /**
     * The provider as the hook script hashes it: vpn.conf holds the name with single
     * quotes dropped (the template quotes it with them).
     */
    public static function providerSum(string $provider): string
    {
        return hash('sha256', str_replace("'", '', $provider));
    }

    public static function donePage(string $username): string
    {
        $u = htmlspecialchars($username, ENT_QUOTES);
        $title = htmlspecialchars(gettext('VPN authorized'), ENT_QUOTES);
        $body = sprintf(
            htmlspecialchars(gettext('Signed in as %s. You can close this window and return to your VPN client.')),
            '<strong>' . $u . '</strong>'
        );
        return "<!doctype html><html><head><meta charset='utf-8'><title>{$title}</title>"
            . "<style>body{font-family:sans-serif;text-align:center;margin-top:4em;color:#1b5e20}</style>"
            . "</head><body><h2>&#10003; {$title}</h2>"
            . "<p>{$body}</p>"
            . "</body></html>";
    }
}
