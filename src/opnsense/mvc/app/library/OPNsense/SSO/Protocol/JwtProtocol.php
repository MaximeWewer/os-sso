<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO\Protocol;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use OPNsense\SSO\ClaimPath;
use OPNsense\SSO\JwkSet;
use OPNsense\SSO\NormalizedIdentity;
use OPNsense\SSO\StateDir;
use OPNsense\SSO\TokenType;

/**
 * Forward-auth provider: validates a signed JWT handed over by a TRUSTED upstream
 * proxy in an HTTP header. There is no redirect ceremony -- the proxy
 * already authenticated the user and vouches for them with a signature.
 *
 * This object only does the cryptographic + claim validation; the controller is
 * responsible for the part that makes this safe at all: refusing the header unless
 * the request actually comes from the configured proxy source IP. A JWT that merely
 * verifies is NOT enough -- without the source gate anyone could forge the header.
 *
 * Hard rules:
 *   - Asymmetric algorithms only (RS256/ES256/EdDSA...). A symmetric "HS" alg with a
 *     public verification key is the classic alg-confusion takeover -- refused here.
 *   - `iss` and `aud` are pinned; `exp`/`nbf` enforced by firebase/php-jwt.
 */
final class JwtProtocol
{
    private const HTTP_TIMEOUT = 8;
    private const MAX_BODY = 1048576;
    private const MAX_LEEWAY = 300;
    private const JWKS_TTL = 3600;

    private string $issuer;
    private string $audience;
    private string $jwksUrl;
    private string $publicKey;
    /** @var string[] */
    private array $algorithms;
    private string $usernameClaim;
    private string $groupsClaim;
    /** reject a token whose iat is older than this many seconds (0 = no limit) */
    private int $maxAge;
    /** accept each token only once within its remaining lifetime */
    private bool $singleUse;

    /** The protocol as a JWT authentication server is configured (OPNsense\Auth\SsoJwt). */
    public static function forServer(object $auth): self
    {
        return new self([
            'issuer' => $auth->ssoJwtIssuer,
            'audience' => $auth->ssoJwtAudience,
            'jwks_url' => $auth->ssoJwtJwksUrl,
            'public_key' => $auth->ssoJwtPublicKey,
            'algorithms' => (array)$auth->ssoJwtAlgorithms,
            'leeway' => $auth->ssoJwtClockSkew,
            'max_age' => $auth->ssoJwtMaxAge,
            'single_use' => $auth->ssoJwtSingleUse,
            'username_claim' => $auth->ssoUsernameClaim,
            'groups_claim' => $auth->ssoGroupsClaim,
        ]);
    }

    public function __construct(array $cfg)
    {
        $this->issuer = (string)($cfg['issuer'] ?? '');
        $this->audience = (string)($cfg['audience'] ?? '');
        $this->jwksUrl = rtrim((string)($cfg['jwks_url'] ?? ''), '/');
        $this->publicKey = trim((string)($cfg['public_key'] ?? ''));
        $this->algorithms = !empty($cfg['algorithms']) ? array_values($cfg['algorithms']) : ['RS256', 'ES256'];
        $this->usernameClaim = (string)($cfg['username_claim'] ?? 'preferred_username');
        $this->groupsClaim = (string)($cfg['groups_claim'] ?? 'groups');
        $this->maxAge = max(0, (int)($cfg['max_age'] ?? 0));
        $this->singleUse = (bool)($cfg['single_use'] ?? false);

        if (!class_exists(\Firebase\JWT\JWT::class)) {
            require_once __DIR__ . '/../vendor/autoload.php';
        }

        if ($this->issuer === '' || $this->audience === '') {
            throw new \RuntimeException('JWT: issuer and audience are required');
        }
        // Asymmetric only -- never let a public key double as an HMAC secret.
        foreach ($this->algorithms as $a) {
            if (stripos((string)$a, 'HS') === 0 || strcasecmp((string)$a, 'none') === 0) {
                throw new \RuntimeException('JWT: symmetric/none algorithms are not allowed');
            }
        }
        if ($this->jwksUrl !== '' && stripos($this->jwksUrl, 'https://') !== 0) {
            throw new \RuntimeException('JWT: JWKS URL must be https');
        }
        if ($this->jwksUrl === '' && $this->publicKey === '') {
            throw new \RuntimeException('JWT: a JWKS URL or a static public key is required');
        }
        // Configurable clock-skew tolerance for exp/nbf (default 60s, capped).
        $leeway = (int)($cfg['leeway'] ?? 60);
        JWT::$leeway = max(0, min($leeway, self::MAX_LEEWAY));
    }

    /**
     * Verify a raw JWT string and return the validated identity.
     * @throws \RuntimeException on any signature/claim failure
     */
    public function verify(string $jwt): NormalizedIdentity
    {
        if ($jwt === '') {
            throw new \RuntimeException('JWT: empty token');
        }
        // Explicit typing (RFC 8725): a logout token, a DPoP proof or a security event is
        // not a login, whatever it carries. An access token (at+jwt) is: proxies such as
        // oauth2-proxy forward exactly that.
        TokenType::refuse($jwt, [TokenType::LOGOUT, TokenType::DPOP, TokenType::SECEVENT], 'JWT');
        // decode() enforces signature + exp/nbf and rejects alg:none. Each key carries
        // its own algorithm, so the token cannot downgrade to a different alg.
        try {
            $claims = JWT::decode($jwt, $this->keys(false, $jwt));
        } catch (\UnexpectedValueException $e) {
            // Unknown kid => the proxy likely rotated keys: refetch JWKS once. Only
            // meaningful for the JWKS case; a static key has no kid to miss.
            if ($this->jwksUrl === '' || stripos($e->getMessage(), 'kid') === false) {
                throw $e;
            }
            $claims = JWT::decode($jwt, $this->keys(true, $jwt));
        }

        if (!isset($claims->iss) || !hash_equals($this->issuer, (string)$claims->iss)) {
            throw new \RuntimeException('JWT: issuer mismatch');
        }
        $aud = (array)($claims->aud ?? []);
        if (!in_array($this->audience, $aud, true)) {
            throw new \RuntimeException('JWT: audience does not contain this service');
        }
        // decode() only enforces exp WHEN present; a forward-auth token without exp
        // would be replayable forever. Require it so the proxy-minted token expires.
        if (!isset($claims->exp)) {
            throw new \RuntimeException('JWT: token has no exp claim');
        }
        // iat is what bounds the replay window below; without it "how old is this
        // token" has no answer, and a long exp is the only thing left.
        if (!isset($claims->iat)) {
            throw new \RuntimeException('JWT: token has no iat claim');
        }
        if ($this->maxAge > 0 && (time() - (int)$claims->iat) > $this->maxAge + JWT::$leeway) {
            throw new \RuntimeException('JWT: token is older than the configured maximum age');
        }
        if ($this->singleUse) {
            $this->guardReplay($claims, $jwt);
        }
        return $this->toIdentity((array)$claims);
    }

    /**
     * Accept a token once. A signed JWT is a bearer credential: whoever holds the
     * bytes is the user, so anything that can read it (a proxy access log, a debug
     * dump) can log in as them until it expires. Opt-in, because a proxy that hands
     * the SAME token to every request -- the common oauth2-proxy setup -- would see
     * its second login refused; turn it on when the proxy mints a fresh token.
     *
     * Keyed by jti when present, else by a digest of the token itself (unique per
     * token, since the signature is). The marker only has to outlive the token, so
     * it is swept once exp has passed.
     */
    private function guardReplay(object $claims, string $jwt): void
    {
        $key = isset($claims->jti) && is_scalar($claims->jti)
            ? 'jti:' . (string)$claims->jti
            : 'tok:' . hash('sha256', $jwt);
        try {
            $dir = StateDir::path('jwt-seen');
        } catch (\RuntimeException $e) {
            // No trustworthy place to remember tokens: refuse rather than silently
            // downgrade to no replay protection when the operator asked for it.
            throw new \RuntimeException('JWT: replay protection unavailable: ' . $e->getMessage());
        }
        $this->sweepSeen($dir);
        $file = $dir . '/' . hash('sha256', $this->issuer . '|' . $key) . '.json';
        // Exclusive create: succeeds exactly once per token.
        $fp = @fopen($file, 'x');
        if ($fp === false) {
            throw new \RuntimeException('JWT: token replay detected');
        }
        fwrite($fp, json_encode(['exp' => (int)$claims->exp]));
        fclose($fp);
        @chmod($file, 0600);
    }

    /** Drop replay markers for tokens that have expired anyway. */
    private function sweepSeen(string $dir): void
    {
        $now = time();
        foreach (glob($dir . '/*.json') ?: [] as $f) {
            $entry = json_decode((string)@file_get_contents($f), true);
            $exp = is_array($entry) ? (int)($entry['exp'] ?? 0) : 0;
            if ($exp + self::MAX_LEEWAY < $now) {
                @unlink($f);
            }
        }
    }

    /**
     * @return \Firebase\JWT\Key|\Firebase\JWT\Key[] a keyset (JWKS, looked up by kid)
     *         or a single Key (static PEM, which needs no kid in the token header)
     */
    private function keys(bool $force, string $jwt)
    {
        $algorithm = JwkSet::algorithm($jwt, $this->algorithms);
        if ($this->jwksUrl !== '') {
            $cacheKey = 'jwks_' . $this->jwksUrl;
            $raw = $force ? null : $this->cacheGet($cacheKey);
            if ($raw === null) {
                $raw = $this->httpGetJson($this->jwksUrl);
                $this->cacheSet($cacheKey, $raw);
            }
            // JWKS entries that omit "alg" get one inferred from their key type,
            // using the token algorithm after enforcing the configured allowlist.
            return JwkSet::parse($raw, $this->algorithms, $jwt);
        }
        // Static PEM public key: a single Key, so decode() does not require a "kid".
        // The configured allowlist has already approved this algorithm.
        return new Key($this->publicKey, $algorithm);
    }

    private function toIdentity(array $claims): NormalizedIdentity
    {
        $id = new NormalizedIdentity('');
        $id->subject = NormalizedIdentity::subject(self::scalarClaim($claims['sub'] ?? ''));
        $id->username = self::scalarClaim(ClaimPath::get($claims, $this->usernameClaim));
        $id->email = self::scalarClaim($claims['email'] ?? '');
        $id->emailVerified = filter_var($claims['email_verified'] ?? false, FILTER_VALIDATE_BOOL);
        $id->usernameUnverified = $this->usernameClaim === 'email' && !$id->emailVerified;
        $id->displayName = self::scalarClaim($claims['name'] ?? '');
        $id->groups = ClaimPath::groups($claims, $this->groupsClaim);
        $id->raw = $claims;
        return $id;
    }

    /**
     * An identity claim usable as a string: scalars only. A multi-valued (array)
     * or object claim returns '' instead of degrading to the literal "Array",
     * which would otherwise collide every such user onto one local account.
     */
    private static function scalarClaim($value): string
    {
        return is_scalar($value) ? (string)$value : '';
    }

    /* ---- JWKS disk cache (TTL, www-owned, 0600) ----------------------- */

    /**
     * Cache file inside the vetted state directory. A JWKS cache anyone else can
     * write is a signature-verification bypass, so StateDir refuses a directory it
     * does not fully control and we simply run cacheless.
     */
    private function cacheFile(string $key): string
    {
        return StateDir::path('jwt') . '/' . hash('sha256', $key) . '.json';
    }

    private function cacheGet(string $key): ?array
    {
        try {
            $f = $this->cacheFile($key);
        } catch (\RuntimeException $e) {
            return null; // no usable cache: fall through to a live fetch
        }
        if (!is_file($f) || (time() - (int)@filemtime($f)) > self::JWKS_TTL) {
            return null;
        }
        $data = json_decode((string)@file_get_contents($f), true);
        return is_array($data) ? $data : null;
    }

    private function cacheSet(string $key, array $data): void
    {
        try {
            $f = $this->cacheFile($key);
        } catch (\RuntimeException $e) {
            \OPNsense\SSO\Syslog::write(LOG_WARNING, 'os-sso jwt: cache disabled: ' . $e->getMessage());
            return;
        }
        @file_put_contents($f, json_encode($data), LOCK_EX);
        @chmod($f, 0600);
    }

    private function httpGetJson(string $url): array
    {
        if (stripos($url, 'https://') !== 0) {
            throw new \RuntimeException('JWT: refusing non-https JWKS ' . $url);
        }
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT => self::HTTP_TIMEOUT,
            CURLOPT_TIMEOUT => self::HTTP_TIMEOUT,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HTTPHEADER => ['Accept: application/json'],
            CURLOPT_NOPROGRESS => false,
            CURLOPT_PROGRESSFUNCTION => fn($c, $dt, $dn) => $dn > self::MAX_BODY ? 1 : 0,
        ]);
        $resp = curl_exec($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err = curl_error($ch);
        if ($resp === false) {
            throw new \RuntimeException('JWT: JWKS fetch failed: ' . $err);
        }
        if ($code < 200 || $code >= 300) {
            throw new \RuntimeException('JWT: JWKS HTTP ' . $code);
        }
        $json = json_decode((string)$resp, true);
        if (!is_array($json)) {
            throw new \RuntimeException('JWT: JWKS is not valid JSON');
        }
        return $json;
    }
}
