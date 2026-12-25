<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Config;

/**
 * Which provider an e-mail address signs in with (home realm discovery).
 *
 * A firewall serving several organisations -- an MSP, a group of companies, staff and
 * contractors -- otherwise shows one button per IdP and leaves the person to guess.
 * Each OIDC or SAML provider can list the e-mail domains it serves; the sign-in page
 * then offers one box, and the domain of what is typed there picks the provider. The
 * address also goes to an OIDC IdP as login_hint, so it is not asked for twice.
 *
 * This only chooses where to send the browser. Who may sign in is still decided by
 * the provider, on the identity it asserts: typing someone else's address sends you
 * to their IdP's login page, nothing more.
 */
final class HomeRealm
{
    /** Longest address passed on as a hint (RFC 5321's path limit). */
    private const MAX_ADDRESS = 254;

    /** The doors a discovery can be for: the VPN client never shows a sign-in page. */
    public const SERVICES = [ServiceScope::WEBGUI, ServiceScope::PORTAL];

    /**
     * "corp.example, @Example.ORG" -> ['corp.example', 'example.org']
     *
     * @return string[]
     */
    public static function parseDomains(string $spec): array
    {
        $out = [];
        foreach (preg_split('/[\s,]+/', strtolower($spec)) ?: [] as $domain) {
            $domain = ltrim(trim($domain), '@');
            if ($domain !== '' && !in_array($domain, $out, true)) {
                $out[] = $domain;
            }
        }
        return $out;
    }

    /** Field validator: domain names, comma separated. */
    public static function validateDomains($value): array
    {
        foreach (self::parseDomains((string)$value) as $domain) {
            if (!self::isDomain($domain)) {
                return [sprintf(gettext('"%s" is not a domain name.'), $domain)];
            }
        }
        return [];
    }

    /** The domain of an address, lower-cased; '' when it is not an address. */
    public static function domainOf(string $address): string
    {
        $address = self::loginHint($address);
        $at = strrpos($address, '@');
        if ($at === false) {
            return '';
        }
        $domain = strtolower(substr($address, $at + 1));
        return self::isDomain($domain) ? $domain : '';
    }

    /**
     * An address fit to send to an IdP as login_hint, or ''.
     *
     * Deliberately strict: it ends up in a URL to a third party and in its sign-in form,
     * so anything beyond "local@domain" in printable characters is not passed on.
     */
    public static function loginHint(string $value): string
    {
        $value = trim($value);
        if ($value === '' || strlen($value) > self::MAX_ADDRESS
            || !preg_match('/^[^\s@<>"\'\\\\\x00-\x1f\x7f]+@[^\s@<>"\'\\\\\x00-\x1f\x7f]+$/D', $value)
        ) {
            return '';
        }
        return $value;
    }

    /**
     * The provider serving this address on this door, or null.
     *
     * The domain must match exactly, or be a subdomain of a listed one
     * (eu.corp.example under corp.example). When several providers list it, the most
     * specific listing wins, then the one configured first -- SSO Diagnostics points
     * the overlap out.
     *
     * @return array{name:string,type:string}|null
     */
    public static function providerFor(string $address, string $service): ?array
    {
        $domain = self::domainOf($address);
        if ($domain === '' || !in_array($service, self::SERVICES, true)) {
            return null;
        }
        $best = null;
        $bestLength = -1;
        foreach (self::routes($service) as $route) {
            foreach ($route['domains'] as $listed) {
                if (($domain === $listed || str_ends_with($domain, '.' . $listed)) && strlen($listed) > $bestLength) {
                    $best = ['name' => $route['name'], 'type' => $route['type']];
                    $bestLength = strlen($listed);
                }
            }
        }
        return $best;
    }

    /** Whether any provider of this door lists a domain, i.e. the box is worth showing. */
    public static function offered(string $service): bool
    {
        return self::routes($service) !== [];
    }

    /**
     * Domains more than one provider lists for the same door: the address goes to one
     * of them only, which is worth telling the operator.
     *
     * @return array<string,string[]> domain => provider names
     */
    public static function overlaps(): array
    {
        $out = [];
        foreach (self::SERVICES as $service) {
            $claims = [];
            foreach (self::routes($service) as $route) {
                foreach ($route['domains'] as $domain) {
                    $claims[$domain][] = $route['name'];
                }
            }
            foreach ($claims as $domain => $names) {
                if (count($names) > 1) {
                    $out[$domain] = array_values(array_unique(array_merge($out[$domain] ?? [], $names)));
                }
            }
        }
        return $out;
    }

    /**
     * Where the browser goes to sign in: the provider's own login endpoint, with the
     * address as a hint (OIDC; SAML has no standard way to carry it) and the portal's
     * zone and destination passed through.
     */
    public static function loginUrl(array $provider, string $address, string $cp = '', string $cpurl = ''): string
    {
        $query = ['provider' => $provider['name']];
        if ($provider['type'] === 'oidc') {
            $hint = self::loginHint($address);
            if ($hint !== '') {
                $query['login_hint'] = $hint;
            }
        }
        if ($cp !== '') {
            $query['cp'] = $cp;
            $query['cpurl'] = $cpurl;
        }
        return '/api/sso/' . $provider['type'] . '/login?' . http_build_query($query);
    }

    /** @return array<int,array{name:string,type:string,domains:string[]}> */
    private static function routes(string $service): array
    {
        $out = [];
        foreach ((Config::getInstance()->object()->system->authserver ?? []) as $server) {
            $type = (string)$server->type;
            // JWT forward-auth is started by the proxy in front, not by a redirect.
            if (!in_array($type, ['oidc', 'saml'], true)) {
                continue;
            }
            $domains = array_values(array_filter(
                self::parseDomains((string)($server->sso_email_domains ?? '')),
                [self::class, 'isDomain']
            ));
            if ($domains === []) {
                continue;
            }
            if (!ServiceScope::allows(ServiceScope::parse((string)($server->sso_services ?? '')), $service)) {
                continue;
            }
            $out[] = ['name' => (string)$server->name, 'type' => $type, 'domains' => $domains];
        }
        return $out;
    }

    private static function isDomain(string $domain): bool
    {
        return strlen($domain) <= 253
            && preg_match('/^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/D', $domain) === 1;
    }
}
