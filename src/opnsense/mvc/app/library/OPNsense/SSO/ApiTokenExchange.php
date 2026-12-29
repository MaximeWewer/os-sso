<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/**
 * Workload identity for the OPNsense API: trade a JWT the IdP (or a CI platform) signed
 * for an OPNsense API key that lives a few minutes.
 *
 * The core API only takes an API key and secret, never a bearer token, and offers no
 * hook to change that. So rather than a long-lived key pasted into every pipeline, a
 * job presents the token its platform gives it (GitHub Actions, GitLab, a Kubernetes
 * service account, an IdP client_credentials grant) and gets a key of its own back,
 * for the local account the operator's rules map it to. The session sweeper deletes the
 * key when its time is up.
 *
 * The token is verified as a JWT forward-auth provider verifies one (issuer, audience,
 * asymmetric signature from the JWKS or key, exp and iat, optional maximum age and
 * single use). The rules are the operator's word on who becomes whom:
 *
 *   repository=acme/infra & ref=refs/heads/main => ci-deploy; sub=svc-backup => backup-api
 *
 * Rules are separated by ";", conditions by "&", every condition must hold, the first
 * rule that matches wins, and values match as shell patterns (* and ?), case-sensitive,
 * against the claim at that (dotted) path. A token no rule matches gets nothing.
 */
final class ApiTokenExchange
{
    /** Key lifetime when the provider leaves it empty, and the ceiling (minutes). */
    public const DEFAULT_MINUTES = 15;
    public const MAX_MINUTES = 1440;

    /** @var callable fn(string $username, string $provider, int $expires): array{key:string,secret:string} */
    private $mint;

    /** @param callable|null $mint mints a key that ends at a time; core's own by default */
    public function __construct(?callable $mint = null)
    {
        $this->mint = $mint ?? [ApiKeys::class, 'mint'];
    }

    /**
     * @return array<int,array{when:array<int,array{0:string,1:string}>,user:string}>
     * @throws \InvalidArgumentException naming the rule that does not read
     */
    public static function parseRules(string $spec): array
    {
        $rules = [];
        foreach (array_filter(array_map('trim', explode(';', $spec))) as $rule) {
            $parts = explode('=>', $rule);
            $user = trim($parts[1] ?? '');
            if (count($parts) !== 2 || $user === '') {
                throw new \InvalidArgumentException(sprintf('cannot read the API rule "%s"', $rule));
            }
            $when = [];
            foreach (explode('&', $parts[0]) as $condition) {
                $pair = explode('=', $condition, 2);
                $claim = trim($pair[0]);
                $pattern = trim($pair[1] ?? '');
                if (count($pair) !== 2 || $claim === '' || $pattern === '') {
                    throw new \InvalidArgumentException(sprintf('cannot read the condition "%s"', trim($condition)));
                }
                $when[] = [$claim, $pattern];
            }
            $rules[] = ['when' => $when, 'user' => $user];
        }
        return $rules;
    }

    /** @return string[] validation messages for the auth-server form */
    public static function validate(string $spec): array
    {
        try {
            self::parseRules($spec);
            return [];
        } catch (\InvalidArgumentException $e) {
            return [$e->getMessage()];
        }
    }

    /** The local account the first matching rule names, null when none matches. */
    public static function match(array $rules, array $claims): ?string
    {
        foreach ($rules as $rule) {
            foreach ($rule['when'] as [$claim, $pattern]) {
                // A list claim (groups, Teleport's roles) holds when one of its values does.
                $value = ClaimPath::get($claims, $claim);
                $values = is_array($value) ? array_filter($value, 'is_scalar') : (is_scalar($value) ? [$value] : []);
                $hit = false;
                foreach ($values as $v) {
                    if (fnmatch($pattern, (string)$v, FNM_NOESCAPE)) {
                        $hit = true;
                        break;
                    }
                }
                if (!$hit) {
                    continue 2;
                }
            }
            return $rule['user'];
        }
        return null;
    }

    /**
     * Whether a stolen token can be traded for a key for as long as it is valid: the
     * exchange is on, with neither a maximum token age nor single use to bound it.
     */
    public static function unbounded(object $auth): bool
    {
        return !empty($auth->ssoApiExchange)
            && (int)($auth->ssoJwtMaxAge ?? 0) <= 0
            && empty($auth->ssoJwtSingleUse);
    }

    /** Minutes a key lives on this provider. */
    public static function minutes(object $auth): int
    {
        $minutes = (int)($auth->ssoApiKeyMinutes ?? 0);
        return min(self::MAX_MINUTES, $minutes > 0 ? $minutes : self::DEFAULT_MINUTES);
    }

    /**
     * Trade a verified identity for a key.
     *
     * @param object $auth the JWT provider (OPNsense\Auth\SsoJwt)
     * @param NormalizedIdentity $identity what its protocol verified
     * @return array{api_key:string,api_secret:string,username:string,expires_in:int}
     * @throws \RuntimeException when the provider does not exchange, the identity holds none
     *         of its required groups, no rule matches, or the account may not hold a key
     */
    public function exchange(object $auth, string $provider, NormalizedIdentity $identity, string $ip): array
    {
        if (empty($auth->ssoApiExchange)) {
            throw new \RuntimeException(sprintf("SSO: '%s' does not exchange tokens for API keys", $provider));
        }
        // The provider's own door, as for a login: a rule says who a token becomes, not that
        // the provider's required groups do not apply to it. Never a reason to disable
        // anything, though: the account a rule names is not the caller's.
        AccessPolicy::assert((array)($auth->ssoRequiredGroups ?? []), $identity);
        $username = self::match(self::parseRules((string)($auth->ssoApiUsers ?? '')), $identity->raw);
        if ($username === null) {
            throw new \RuntimeException(sprintf(
                "SSO: no API rule of '%s' matches the token of '%s'",
                $provider,
                preg_replace('/[^\x20-\x7e]/', '', $identity->subject)
            ));
        }
        $accounts = new LocalAccountWriter();
        $node = $accounts->findByName($username);
        if ($node === null) {
            throw new \RuntimeException(sprintf("SSO: the API rule names '%s', which does not exist", $username));
        }
        if ((string)$node->uid === '0') {
            // root's key is the firewall: never handed out by a rule.
            throw new \RuntimeException('SSO: an API rule may not name root');
        }
        if ($accounts->sharesUid($node)) {
            // The key would act with the other account's groups (GHSA-wvvw-f723-h7ph).
            throw new \RuntimeException(sprintf(
                "SSO: the API rule names '%s', which shares its uid with another local account",
                $username
            ));
        }
        LocalAccount::assertUsable($node);

        $minutes = self::minutes($auth);
        $key = ($this->mint)($username, $provider, time() + 60 * $minutes);
        AuditLog::event('api_key_issued', [
            'user' => $username,
            'provider' => $provider,
            'subject' => $identity->subject,
            'minutes' => $minutes,
            'ip' => $ip,
        ], LOG_WARNING);
        return [
            'api_key' => (string)$key['key'],
            'api_secret' => (string)$key['secret'],
            'username' => $username,
            'expires_in' => 60 * $minutes,
        ];
    }
}
