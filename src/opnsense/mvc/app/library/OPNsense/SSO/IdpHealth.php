<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Config;

/**
 * Whether each provider's IdP still answers, checked from the firewall on a schedule.
 *
 * An IdP the firewall cannot reach stops every SSO login, and until now the first to
 * notice was whoever tried to sign in -- the local password is the way in then, and an
 * operator wants to know before they need it. The scheduled sweeper calls run(): it
 * fetches what a login would fetch first (OIDC discovery and its JWKS, the SAML metadata
 * document, the forward-auth JWKS), straight from the network and never through or into
 * the protocols' caches, so a probe can neither hide an outage behind a cached document
 * nor poison the cache logins read.
 *
 * Two failures in a row mark a provider down -- one lost request every ten minutes is
 * not an outage -- and only the changes are written to the audit log: idp_unreachable
 * when it goes down, idp_recovered when it answers again, for syslog or Wazuh to alert
 * on. The dashboard and the diagnostics page read the last state back with status().
 *
 * What has nothing remote to ask is not probed: a SAML provider configured by hand and
 * a forward-auth provider with a static key log in without the firewall reaching out.
 */
final class IdpHealth
{
    /** Consecutive failed probes after which a provider is reported down. */
    public const FAILURES_BEFORE_DOWN = 2;

    public const UP = 'up';
    public const DOWN = 'down';
    /** Failed the last probe, not yet enough times to be called down. */
    public const FAILING = 'failing';

    private const TIMEOUT = 8;
    private const MAX_BODY = 1048576;

    /** @var string|null test seam: where the last state is kept */
    public static ?string $stateFile = null;

    /** @var callable|null test seam: fn(\SimpleXMLElement $server): void, throws when unreachable */
    public static $probe = null;

    /**
     * Probe every provider that has something remote to ask, and log what changed.
     *
     * @return array{probed:int,down:int} how many were probed, how many are down now
     */
    public static function run(?int $now = null): array
    {
        $now ??= time();
        $before = self::loadState();
        $after = [];
        $down = 0;
        foreach (self::servers() as $server) {
            $name = (string)$server->name;
            $prev = $before[$name] ?? ['state' => self::UP, 'failures' => 0, 'since' => $now];
            try {
                self::probe($server);
                if ($prev['state'] === self::DOWN) {
                    AuditLog::event('idp_recovered', [
                        'provider' => $name,
                        'down_for' => (string)max(0, $now - (int)($prev['since'] ?? $now)),
                    ], LOG_NOTICE);
                }
                $since = $prev['state'] === self::UP ? (int)($prev['since'] ?? $now) : $now;
                $after[$name] = ['state' => self::UP, 'failures' => 0, 'since' => $since, 'checked' => $now];
            } catch (\Throwable $e) {
                $failures = (int)($prev['failures'] ?? 0) + 1;
                $error = self::oneLine($e->getMessage());
                if ($prev['state'] === self::DOWN) {
                    $state = self::DOWN;
                    $since = (int)($prev['since'] ?? $now);
                } elseif ($failures >= self::FAILURES_BEFORE_DOWN) {
                    $state = self::DOWN;
                    // Down since the first failure of the run, not since it was noticed.
                    $since = $prev['state'] === self::FAILING ? (int)($prev['since'] ?? $now) : $now;
                    AuditLog::event('idp_unreachable', [
                        'provider' => $name,
                        'error' => $error,
                        'failures' => (string)$failures,
                        'since' => gmdate('Y-m-d\TH:i:s\Z', $since),
                    ], LOG_ERR);
                } else {
                    $state = self::FAILING;
                    $since = $now;
                }
                if ($state === self::DOWN) {
                    $down++;
                }
                $after[$name] = [
                    'state' => $state, 'failures' => $failures, 'since' => $since,
                    'checked' => $now, 'error' => $error,
                ];
            }
        }
        // A provider removed meanwhile drops out, so the file never outgrows the config.
        if ($after !== $before) {
            self::saveState($after);
        }
        return ['probed' => count($after), 'down' => $down];
    }

    /**
     * The last known state of every probed provider, as run() left it.
     *
     * @return array<string,array{state:string,failures:int,since:int,checked:int,error?:string}>
     */
    public static function status(): array
    {
        $state = self::loadState();
        $known = [];
        foreach (self::servers() as $server) {
            $name = (string)$server->name;
            if (isset($state[$name])) {
                $known[$name] = $state[$name];
            }
        }
        return $known;
    }

    /** Whether the firewall has anything to ask this provider's IdP. */
    public static function hasRemote(\SimpleXMLElement $server): bool
    {
        return self::targets($server) !== [];
    }

    /** One probe: every URL a login would fetch first must answer with a usable document. */
    public static function probe(\SimpleXMLElement $server): void
    {
        if (self::$probe !== null) {
            (self::$probe)($server);
            return;
        }
        foreach (self::targets($server) as [$kind, $url]) {
            $body = self::get($url);
            switch ($kind) {
                case 'discovery':
                    $doc = json_decode($body, true);
                    if (!is_array($doc) || empty($doc['issuer']) || empty($doc['jwks_uri'])) {
                        throw new \RuntimeException('discovery document unusable');
                    }
                    self::jwks(self::get((string)$doc['jwks_uri']));
                    break;
                case 'jwks':
                    self::jwks($body);
                    break;
                case 'metadata':
                    // Reachability, not trust: the signature is the login's business.
                    if (stripos($body, 'EntityDescriptor') === false) {
                        throw new \RuntimeException('metadata document unusable');
                    }
                    break;
            }
        }
    }

    /** @return array<int,array{0:string,1:string}> what to fetch, as [kind, url] */
    private static function targets(\SimpleXMLElement $server): array
    {
        $field = fn(string $key) => trim((string)($server->{$key} ?? ''));
        switch ((string)$server->type) {
            case 'oidc':
                $issuer = $field('sso_issuer');
                return $issuer === '' ? [] : [['discovery', rtrim($issuer, '/') . '/.well-known/openid-configuration']];
            case 'saml':
                $url = $field('sso_idp_metadata_url');
                return $url === '' ? [] : [['metadata', $url]];
            case 'jwt':
                $url = $field('sso_jwt_jwks_url');
                return $url === '' ? [] : [['jwks', $url]];
        }
        return [];
    }

    private static function jwks(string $body): void
    {
        $doc = json_decode($body, true);
        if (!is_array($doc) || !is_array($doc['keys'] ?? null) || $doc['keys'] === []) {
            throw new \RuntimeException('JWKS has no keys');
        }
    }

    /** Verified https GET, no redirects, bounded in time and size. */
    private static function get(string $url): string
    {
        if (stripos($url, 'https://') !== 0) {
            throw new \RuntimeException('not an https URL: ' . $url);
        }
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT => self::TIMEOUT,
            CURLOPT_TIMEOUT => self::TIMEOUT,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_NOPROGRESS => false,
            CURLOPT_PROGRESSFUNCTION => fn($c, $dt, $dn) => $dn > self::MAX_BODY ? 1 : 0,
        ]);
        $body = curl_exec($ch);
        $err = curl_error($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        if ($body === false) {
            throw new \RuntimeException($url . ': ' . $err);
        }
        if ($code < 200 || $code >= 300) {
            throw new \RuntimeException($url . ': HTTP ' . $code);
        }
        return (string)$body;
    }

    /** @return \SimpleXMLElement[] the SSO providers that have something remote to probe */
    private static function servers(): array
    {
        $out = [];
        foreach ((Config::getInstance()->object()->system->authserver ?? []) as $server) {
            if (in_array((string)$server->type, ['oidc', 'saml', 'jwt'], true) && self::hasRemote($server)) {
                $out[] = $server;
            }
        }
        return $out;
    }

    private static function oneLine(string $text): string
    {
        return trim((string)preg_replace('/\s+/', ' ', $text));
    }

    private static function loadState(): array
    {
        $file = self::stateFile();
        if ($file === null || !is_file($file)) {
            return [];
        }
        $data = json_decode((string)@file_get_contents($file), true);
        return is_array($data) ? array_filter($data, 'is_array') : [];
    }

    private static function saveState(array $state): void
    {
        $file = self::stateFile();
        if ($file === null) {
            return;
        }
        @file_put_contents($file, json_encode($state), LOCK_EX);
        @chmod($file, 0600);
    }

    private static function stateFile(): ?string
    {
        if (self::$stateFile !== null) {
            return self::$stateFile;
        }
        try {
            return StateDir::path('run') . '/idp-health.json';
        } catch (\RuntimeException $e) {
            return null;
        }
    }
}
