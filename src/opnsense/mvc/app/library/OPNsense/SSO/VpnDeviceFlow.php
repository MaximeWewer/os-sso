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
 * OpenVPN sign-in for a client with no browser: the OAuth device flow (RFC 8628).
 *
 * The web-auth path hands the client a URL to open; a headless client (a server, a
 * router, a terminal session) has nothing to open it with. So instead the firewall asks
 * the IdP for a device code, the client shows the user what to do through OpenVPN's
 * challenge/response text (CR_TEXT) -- "open this page on any device and enter this
 * code" -- and a background process polls the IdP until the user approves or refuses.
 * The verdict then goes through vpn_verdict.sh like any other, with the same provider
 * and username checks. What it does not get is the web path's browser-address check:
 * there is no browser on the client's address, by design. The device code stands in for
 * it -- single use, short-lived, and known only to the client it was shown to.
 *
 * State per attempt: device-<sid>.json next to the session file the hook wrote, in the
 * same root-only directory, swept by the hook with it.
 */
final class VpnDeviceFlow
{
    public const DIR = '/var/db/os-sso-vpn';

    /** Consecutive errors (network, IdP down) after which the poller gives up. */
    private const MAX_ERRORS = 5;

    /**
     * Seconds the IdP gets to hand out a code. OpenVPN waits for the hook, and serves
     * nobody else meanwhile; it reads the challenge when the hook returns, so this part
     * cannot be left to the detached poller.
     */
    private const START_TIME = 3;

    /** Seconds a provider that let that time pass is not asked again, for the same reason. */
    private const HOLD = 60;

    private string $dir;
    /** @var callable fn(string $provider): object (limitTotalTime, startDeviceAuthorization, pollDeviceAuthorization) */
    private $protocolFor;
    /** @var callable fn(string $sid, string $provider, NormalizedIdentity $id, string $clientIp): void */
    private $grant;
    /** @var callable fn(string $sid, string $clientIp): void */
    private $deny;
    /** @var callable fn(int $seconds): void */
    private $sleep;
    /** @var callable fn(): int */
    private $now;

    public function __construct(
        string $dir = self::DIR,
        ?callable $protocolFor = null,
        ?callable $grant = null,
        ?callable $deny = null,
        ?callable $sleep = null,
        ?callable $now = null
    ) {
        $this->dir = rtrim($dir, '/');
        $this->protocolFor = $protocolFor ?? [self::class, 'protocol'];
        $this->grant = $grant ?? [self::class, 'grantTunnel'];
        $this->deny = $deny ?? [self::class, 'denyTunnel'];
        $this->sleep = $sleep ?? 'sleep';
        $this->now = $now ?? 'time';
    }

    /**
     * Ask the IdP for a device code for this attempt.
     *
     * @param int $timeout how long OpenVPN waits for the verdict (the profile's)
     * @return string what the client shows the user (one line, for CR_TEXT)
     * @throws \RuntimeException on an unknown session, or when the IdP will not start one
     */
    public function start(string $sid, string $provider, int $timeout): string
    {
        $sid = self::sid($sid);
        if (!is_file($this->dir . '/' . $sid)) {
            throw new \RuntimeException('unknown VPN session');
        }
        $code = $this->requestCode($provider);
        $state = [
            'provider' => $provider,
            'device_code' => $code['device_code'],
            'interval' => (int)$code['interval'],
            'expires_at' => ($this->now)() + min((int)$code['expires_in'], $timeout),
        ];
        $file = $this->stateFile($sid);
        if (@file_put_contents($file, json_encode($state), LOCK_EX) === false || !@chmod($file, 0600)) {
            throw new \RuntimeException('cannot record the device authorization');
        }
        // No answer is expected back: the tunnel comes up on its own once the user has
        // approved at the IdP, so the text only says where to go.
        if ($code['verification_uri_complete'] !== '') {
            $text = sprintf(
                'Sign in at %s on any device and confirm the code %s.',
                $code['verification_uri_complete'],
                $code['user_code']
            );
        } else {
            $text = sprintf(
                'Sign in at %s on any device and enter the code %s.',
                $code['verification_uri'],
                $code['user_code']
            );
        }
        return self::oneLine($text);
    }

    /**
     * The device code, or a refusal within START_TIME -- and at once for HOLD seconds
     * after the IdP was too slow, or every client that retries would stall the server.
     */
    private function requestCode(string $provider): array
    {
        $hold = $this->dir . '/hold-' . hash('sha256', $provider);
        $since = is_file($hold) ? ($this->now)() - (int)@file_get_contents($hold) : self::HOLD;
        if ($since >= 0 && $since < self::HOLD) {
            throw new \RuntimeException(sprintf(
                'the IdP did not answer in time %d s ago; not asking it again before %d s',
                $since,
                self::HOLD
            ));
        }
        $started = ($this->now)();
        $protocol = ($this->protocolFor)($provider);
        $protocol->limitTotalTime(self::START_TIME);
        try {
            $code = $protocol->startDeviceAuthorization();
        } catch (\Throwable $e) {
            // A refusal that came quickly held nobody up: the next client may try.
            if (($this->now)() - $started >= self::START_TIME - 1) {
                @file_put_contents($hold, (string)($this->now)(), LOCK_EX);
                @chmod($hold, 0600);
            }
            throw $e;
        }
        @unlink($hold);
        return $code;
    }

    /**
     * Wait for the user's answer and deliver the verdict. Runs detached from the hook.
     *
     * @return bool whether the tunnel was authorized
     */
    public function poll(string $sid): bool
    {
        $sid = self::sid($sid);
        $state = json_decode((string)@file_get_contents($this->stateFile($sid)), true);
        if (!is_array($state)) {
            return false;
        }
        $provider = (string)$state['provider'];
        $interval = max(5, (int)$state['interval']);
        $protocol = ($this->protocolFor)($provider);
        $errors = 0;
        try {
            while (($this->now)() < (int)$state['expires_at']) {
                ($this->sleep)($interval);
                // The hook sweeps a session OpenVPN gave up on; nothing left to answer.
                $clientIp = $this->clientIp($sid);
                if ($clientIp === null) {
                    return false;
                }
                try {
                    $answer = $protocol->pollDeviceAuthorization((string)$state['device_code']);
                    $errors = 0;
                } catch (OidcErrorResponse $e) {
                    // access_denied, expired_token: the user or the IdP said no.
                    $this->refuse($sid, $provider, 'device authorization ' . $e->error, $clientIp);
                    return false;
                } catch (\Throwable $e) {
                    if (++$errors >= self::MAX_ERRORS) {
                        $this->refuse($sid, $provider, $e->getMessage(), $clientIp);
                        return false;
                    }
                    continue;
                }
                if ($answer['status'] === 'slow_down') {
                    $interval += 5; // RFC 8628 section 3.5
                    continue;
                }
                if ($answer['status'] !== 'ok') {
                    continue;
                }
                $identity = $answer['identity'];
                $identity->authServer = $provider;
                try {
                    ($this->grant)($sid, $provider, $identity, $clientIp);
                    return true;
                } catch (\Throwable $e) {
                    $this->refuse($sid, $provider, $e->getMessage(), $clientIp, $identity);
                    return false;
                }
            }
            $clientIp = $this->clientIp($sid);
            if ($clientIp !== null) {
                $this->refuse($sid, $provider, 'device authorization expired', $clientIp);
            }
            return false;
        } finally {
            @unlink($this->stateFile($sid));
        }
    }

    private function refuse(
        string $sid,
        string $provider,
        string $reason,
        string $clientIp,
        ?NormalizedIdentity $identity = null
    ): void {
        ($this->deny)($sid, $clientIp);
        AuditLog::event('login_failure', [
            'protocol' => 'oidc-device',
            'provider' => $provider,
            'user' => $identity?->username ?? '',
            'subject' => $identity?->subject ?? '',
            'reason' => $reason,
            'ip' => $clientIp,
        ], LOG_WARNING);
    }

    /** The VPN client's address from the hook's session file, null once it is gone. */
    private function clientIp(string $sid): ?string
    {
        $lines = @file($this->dir . '/' . $sid, FILE_IGNORE_NEW_LINES);
        return is_array($lines) ? (string)($lines[1] ?? '') : null;
    }

    private function stateFile(string $sid): string
    {
        return $this->dir . '/device-' . $sid . '.json';
    }

    private static function sid(string $sid): string
    {
        $sid = preg_replace('/[^a-f0-9]/', '', $sid);
        if ($sid === '') {
            throw new \RuntimeException('invalid VPN session');
        }
        return $sid;
    }

    /** One printable line: it travels in OpenVPN's control channel. */
    private static function oneLine(string $text): string
    {
        return trim((string)preg_replace('/[^\x20-\x7e]+/', ' ', $text));
    }

    /** The configured OIDC provider's protocol. */
    private static function protocol(string $provider): OidcProtocol
    {
        $auth = (new AuthenticationFactory())->get($provider);
        if ($auth === null || $auth->getType() !== 'oidc') {
            throw new \RuntimeException('the device flow needs an OpenID Connect provider');
        }
        return OidcProtocol::forServer($provider, $auth, '');
    }

    /**
     * Everything the web callback does for a VPN login, then the verdict: the provider's
     * scope and required groups, the account mapping, the tunnel, its record.
     */
    private static function grantTunnel(string $sid, string $provider, NormalizedIdentity $identity, string $ip): void
    {
        $auth = (new AuthenticationFactory())->get($provider);
        if ($auth === null || $auth->getType() !== 'oidc') {
            throw new \RuntimeException('unknown OIDC provider');
        }
        ServiceScope::assert((array)$auth->ssoServices, ServiceScope::VPN, $provider);
        AccessPolicy::assert((array)$auth->ssoRequiredGroups, $identity, (bool)$auth->ssoDeprovision);
        $username = (new IdentityMapper(
            StepUp::mapper($auth, false, time()),
            strictBinding: (bool)$auth->ssoStrictBinding
        ))->resolve($identity, (bool)$auth->ssoCreateUsers, (array)$auth->ssoDefaultGroups);
        VpnAuthorizer::grant($sid, $username, $ip, $provider, [
            'issuer' => (string)$auth->ssoIssuer,
            'sub' => $identity->subject,
            'lifetime' => (int)$auth->ssoSessionLifetime,
        ]);
    }

    private static function denyTunnel(string $sid, string $ip): void
    {
        VpnAuthorizer::deny($sid, $ip);
    }
}
