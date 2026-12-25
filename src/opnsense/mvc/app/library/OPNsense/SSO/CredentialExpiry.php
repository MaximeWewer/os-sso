<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Config;

/**
 * Which of the providers' certificates and secrets run out soon, and saying so before
 * they do.
 *
 * Every one of them ends the logins it carries on the day it expires, and nothing on
 * the firewall said so beforehand: an Entra client secret lives 6 to 24 months, a SAML
 * signing certificate a year or three, and the first sign was the help desk. What can
 * be read is read from the credential itself (a certificate's notAfter); a client
 * secret carries no date, so the operator writes the one the IdP showed when it was
 * issued.
 *
 * report() runs from the scheduled sweeper and writes one audit line per credential
 * and day, so a syslog server or Wazuh sees it -- e-mail alerts are deliberately not
 * os-sso's business. The dashboard and the diagnostics page call scan() and show the
 * live state.
 */
final class CredentialExpiry
{
    /** Days before the end from which a credential is reported. */
    public const WARN_DAYS = 30;

    public const OK = 'ok';
    public const EXPIRING = 'expiring';
    public const EXPIRED = 'expired';
    /** An expiring certificate published next to a healthy one: a rollover under way. */
    public const REPLACED = 'replaced';

    /** @var string|null test seam: where report() remembers what it already said */
    public static ?string $stateFile = null;

    /**
     * Every dated credential of every SSO provider.
     *
     * @return array<int,array{provider:string,type:string,credential:string,subject:string,
     *     expires_at:int,days_left:int,state:string,fingerprint:string}>
     */
    public static function scan(?int $now = null): array
    {
        $now ??= time();
        $rows = [];
        foreach ((Config::getInstance()->object()->system->authserver ?? []) as $server) {
            if (in_array((string)$server->type, ['oidc', 'saml', 'jwt'], true)) {
                array_push($rows, ...self::forServer($server, $now));
            }
        }
        return $rows;
    }

    /**
     * The dated credentials of one authentication server.
     *
     * @return array<int,array<string,mixed>>
     */
    public static function forServer(\SimpleXMLElement $server, int $now): array
    {
        $name = (string)$server->name;
        $type = (string)$server->type;
        $rows = [];
        $field = fn(string $key) => trim((string)($server->{$key} ?? ''));

        switch ($type) {
            case 'oidc':
                $expires = self::parseDate($field('sso_client_secret_expires'));
                if ($expires !== null) {
                    $rows[] = self::row($name, $type, 'client_secret', '', $expires, $now, 'date');
                }
                foreach (self::certificates($field('sso_mtls_cert')) as $cert) {
                    $rows[] = self::certRow($name, $type, 'mtls_certificate', $cert, $now);
                }
                break;
            case 'saml':
                foreach (self::certificates($field('sso_idp_x509')) as $cert) {
                    $rows[] = self::certRow($name, $type, 'idp_certificate', $cert, $now);
                }
                foreach (self::certificates($field('sso_idp_metadata_cert')) as $cert) {
                    $rows[] = self::certRow($name, $type, 'metadata_signing_certificate', $cert, $now);
                }
                foreach (self::certificates($field('sso_sp_cert')) as $cert) {
                    $rows[] = self::certRow($name, $type, 'sp_certificate', $cert, $now);
                }
                // What the metadata document published, as last fetched. Read from the
                // cache only: a scheduled job must not be what reaches out to the IdP.
                if ($field('sso_idp_metadata_url') !== '' && $field('sso_idp_x509') === '') {
                    $meta = SamlMetadata::cached(
                        $field('sso_idp_metadata_url'),
                        $field('sso_idp_entity_id'),
                        $field('sso_idp_metadata_cert')
                    );
                    $published = $meta === null ? [] : array_unique(array_filter(array_merge(
                        (array)($meta['x509_signing'] ?? []),
                        [(string)($meta['x509'] ?? '')]
                    )));
                    $group = [];
                    foreach ($published as $body) {
                        foreach (self::certificates($body) as $cert) {
                            $group[] = self::certRow($name, $type, 'idp_certificate_metadata', $cert, $now);
                        }
                    }
                    array_push($rows, ...self::markRollover($group));
                }
                break;
            case 'jwt':
                // A static key is usually a bare public key, which has no date; only a
                // certificate pasted there does.
                foreach (self::certificates($field('sso_jwt_public_key')) as $cert) {
                    $rows[] = self::certRow($name, $type, 'signer_certificate', $cert, $now);
                }
                break;
        }
        return $rows;
    }

    /**
     * Write an audit line for every credential that expires within WARN_DAYS or already
     * has, at most once a day each.
     *
     * @return int how many lines were written
     */
    public static function report(?int $now = null): int
    {
        $now ??= time();
        $today = gmdate('Y-m-d', $now);
        $said = self::loadState();
        $seen = [];
        $written = 0;
        foreach (self::scan($now) as $row) {
            if ($row['state'] !== self::EXPIRING && $row['state'] !== self::EXPIRED) {
                continue;
            }
            // The state is part of the key: a credential that runs out on a day it was
            // already reported as expiring must still be reported as expired.
            $key = hash('sha256', $row['provider'] . '|' . $row['credential'] . '|' . $row['fingerprint'] . '|' . $row['state']);
            $seen[$key] = $said[$key] ?? '';
            if (($said[$key] ?? '') === $today) {
                continue;
            }
            $expired = $row['state'] === self::EXPIRED;
            AuditLog::event($expired ? 'credential_expired' : 'credential_expiring', [
                'provider' => $row['provider'],
                'credential' => $row['credential'],
                'subject' => $row['subject'],
                'expires' => gmdate('Y-m-d', $row['expires_at']),
                'days_left' => (string)$row['days_left'],
            ], $expired ? LOG_ERR : LOG_WARNING);
            $seen[$key] = $today;
            $written++;
        }
        // Only what is still worth saying is remembered: a credential renewed meanwhile
        // drops out, so the file never outgrows the configuration.
        if ($seen !== $said) {
            self::saveState($seen);
        }
        return $written;
    }

    /**
     * 'YYYY-MM-DD' as the first second of that day (UTC), or null.
     *
     * The start of the day rather than its end: the IdP shows the date, not the time,
     * and being told a few hours early is the side to err on.
     */
    public static function parseDate(string $value): ?int
    {
        if (!preg_match('/^(\d{4})-(\d{2})-(\d{2})$/D', $value, $m) || !checkdate((int)$m[2], (int)$m[3], (int)$m[1])) {
            return null;
        }
        return gmmktime(0, 0, 0, (int)$m[2], (int)$m[3], (int)$m[1]);
    }

    /** Field validator: empty, or a real calendar date as YYYY-MM-DD. */
    public static function validateDate($value): array
    {
        $value = trim((string)$value);
        return $value === '' || self::parseDate($value) !== null
            ? [] : [gettext('Enter the expiry date as YYYY-MM-DD.')];
    }

    /**
     * The certificates in a PEM bundle, or in the bare base64 body SAML metadata uses.
     * Anything that is not a certificate (a public or private key) yields nothing.
     *
     * @return array<int,array{subject:string,expires_at:int,fingerprint:string}>
     */
    public static function certificates(string $text): array
    {
        $text = trim($text);
        if ($text === '') {
            return [];
        }
        if (strpos($text, '-----BEGIN') === false) {
            $body = (string)preg_replace('/\s+/', '', $text);
            if (!preg_match('#^[A-Za-z0-9+/]+=*$#', $body)) {
                return [];
            }
            $text = "-----BEGIN CERTIFICATE-----\n" . chunk_split($body, 64, "\n") . "-----END CERTIFICATE-----";
        }
        preg_match_all('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', $text, $m);
        $out = [];
        foreach ($m[0] as $pem) {
            $info = @openssl_x509_parse($pem);
            if (!is_array($info) || empty($info['validTo_time_t'])) {
                continue;
            }
            $subject = (array)($info['subject'] ?? []);
            $cn = $subject['CN'] ?? ($info['name'] ?? '');
            $out[] = [
                'subject' => is_array($cn) ? implode(', ', $cn) : (string)$cn,
                'expires_at' => (int)$info['validTo_time_t'],
                'fingerprint' => (string)@openssl_x509_fingerprint($pem, 'sha256'),
            ];
        }
        return $out;
    }

    /** @param array{subject:string,expires_at:int,fingerprint:string} $cert */
    private static function certRow(string $provider, string $type, string $credential, array $cert, int $now): array
    {
        return self::row($provider, $type, $credential, $cert['subject'], $cert['expires_at'], $now, $cert['fingerprint']);
    }

    private static function row(
        string $provider,
        string $type,
        string $credential,
        string $subject,
        int $expiresAt,
        int $now,
        string $fingerprint
    ): array {
        // Whole days, rounded down: "0" is the last day, negative is past it.
        $daysLeft = (int)floor(($expiresAt - $now) / 86400);
        if ($expiresAt <= $now) {
            $state = self::EXPIRED;
        } elseif ($daysLeft < self::WARN_DAYS) {
            $state = self::EXPIRING;
        } else {
            $state = self::OK;
        }
        return [
            'provider' => $provider,
            'type' => $type,
            'credential' => $credential,
            'subject' => $subject,
            'expires_at' => $expiresAt,
            'days_left' => $daysLeft,
            'state' => $state,
            'fingerprint' => $fingerprint,
        ];
    }

    /**
     * An IdP rolling its key publishes the old and the new certificate side by side for
     * a while. The old one expiring is the rollover working, not a problem: as long as
     * one of them is healthy, the others are marked replaced and not reported.
     */
    private static function markRollover(array $group): array
    {
        $healthy = array_filter($group, fn($row) => $row['state'] === self::OK);
        if ($healthy === []) {
            return $group;
        }
        foreach ($group as &$row) {
            if ($row['state'] !== self::OK) {
                $row['state'] = self::REPLACED;
            }
        }
        return $group;
    }

    /** @return array<string,string> credential key => last day it was reported */
    private static function loadState(): array
    {
        $file = self::stateFile();
        if ($file === null || !is_file($file)) {
            return [];
        }
        $data = json_decode((string)@file_get_contents($file), true);
        return is_array($data) ? array_map('strval', $data) : [];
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
            return StateDir::path('run') . '/expiry-reported.json';
        } catch (\RuntimeException $e) {
            return null; // nowhere safe to remember: report again next time
        }
    }
}
