<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO\Protocol;

use Firebase\JWT\JWT;
use OPNsense\SSO\ClaimPath;
use OPNsense\SSO\ClientAuth;
use OPNsense\SSO\DPoP;
use OPNsense\SSO\RequestObjectStore;
use OPNsense\SSO\JwkSet;
use OPNsense\SSO\ReturnUrl;
use OPNsense\SSO\NormalizedIdentity;
use OPNsense\SSO\StateDir;
use OPNsense\SSO\TokenType;

/**
 * Hand-rolled OpenID Connect Relying Party on top of firebase/php-jwt.
 *
 * Division of labour:
 *   firebase/php-jwt does the cryptographically delicate parts -- JWT signature
 *   verification, exp/nbf/iat with leeway, JWKS parsing, and rejecting alg:none.
 *   WE do discovery, the auth-code+PKCE dance, the token exchange, and -- the
 *   part that actually decides security -- the ID token CLAIM validation. Every
 *   omitted check below is a known RP vulnerability class.
 *
 * Session keys (single-use, cleared on callback):
 *   sso_oidc_state, sso_oidc_nonce, sso_oidc_verifier, sso_oidc_return
 */
final class OidcProtocol implements ProtocolInterface
{
    public const POST_LOGOUT_PATH = '/api/sso/oidc/loggedout';
    private const HTTP_TIMEOUT = 8;       // seconds, short on purpose
    private const MAX_BODY = 1048576;     // 1 MiB cap on IdP responses
    private const LEEWAY = 60;            // max clock skew
    private const DISCO_TTL = 3600;       // discovery document cache TTL
    private const JWKS_TTL = 3600;        // JWKS cache TTL (refetched early on kid miss)
    /** A forced JWKS refresh reuses a copy at most this old (seconds). */
    private const JWKS_MIN_REFRESH = 60;
    private const LOGOUT_TOKEN_TTL = 300; // max age of a back-channel logout token
    /** Token kinds (RFC 8725 explicit typing) that are never an ID token or userinfo. */
    private const NOT_ID_TOKENS = [TokenType::LOGOUT, TokenType::ACCESS, TokenType::DPOP, TokenType::SECEVENT];

    private string $issuer;
    private string $clientId;
    private string $clientSecret;
    /** @var string[] */
    private array $scopes;
    private string $usernameClaim;
    private string $groupsClaim;
    private string $redirectUri;
    private bool $usePkce;
    /** force re-authentication when the IdP session is older than this (0 = off) */
    private int $maxAge;

    /** Ask for a new authentication, whatever session the IdP has (a step-up). */
    private bool $forceAuthn;
    /** ask the IdP to POST the response back instead of putting it in the URL */
    private bool $formPost;
    /** @var string[] authentication context classes we require (empty = any) */
    private array $requiredAcr;
    /** @var array<string,string> extra authorization-request parameters */
    private array $extraParams;
    /** the OIDC "claims" request parameter, as compact JSON ('' = none) */
    private string $claimsRequest;
    /** per-provider session-key prefix so concurrent flows do not clobber each other */
    private string $sessionPrefix;
    /** how this firewall proves it is the client when calling the token endpoint */
    private ClientAuth $clientAuth;
    /** follow an Entra ID group-overage claim to Microsoft Graph */
    private bool $graphOverage;
    /** when the time given to all of this instance's requests is up (null = no such limit) */
    private ?float $deadline = null;
    /** push the authorization request to the IdP instead of sending it through the browser */
    private bool $usePar;
    /** send the authorization request as a signed request object (JAR, RFC 9101) */
    private bool $signedRequest;
    /** Where the IdP fetches a request object by reference; '' sends it by value. */
    private string $requestUriBase;
    /** have the IdP sign the authorization response (JARM) */
    private bool $jarm;
    /** bind the access token to an ephemeral key with DPoP proofs (RFC 9449) */
    private bool $useDpop;
    /** the DPoP key of the login in progress, null when DPoP is off */
    private ?DPoP $dpop = null;

    /** @var array<string,mixed>|null cached discovery document */
    private ?array $discovery = null;

    /** @var string raw id_token from the last successful callback (for RP logout) */
    private string $lastIdToken = '';

    /** @var string state minted by the last startLogin() (correlation key for the flow) */
    private string $lastState = '';

    /** @var string where the login handled by handleCallback() asked to land */
    private string $returnUrl = '/';

    /** @var string `sid` of the last validated ID token (IdP session id, for back-channel logout) */
    private string $lastSid = '';
    /** The refresh token of the last login, '' when the IdP issued none. */
    private string $lastRefreshToken = '';

    /**
     * Test seam: fn(string $url, ?string $postBody, string[] $headers): array{int,
     * array<string,string>, string} answers in place of the network. Never set outside
     * the unit tests.
     *
     * @var callable|null
     */
    public static $transport = null;

    /**
     * The protocol as an OIDC authentication server is configured.
     *
     * @param string $provider the server's name
     * @param object $auth the server (OPNsense\Auth\SsoOidc)
     * @param string $baseUrl where the firewall is reached, for the redirect URI and the
     *        request objects it serves; '' for a caller that starts no login (a refresh)
     * @param array $overrides settings replacing the server's own (a step-up's, StepUp)
     */
    public static function forServer(string $provider, object $auth, string $baseUrl, array $overrides = []): self
    {
        return new self($overrides + [
            'provider' => $provider,
            'issuer' => $auth->ssoIssuer,
            'client_id' => $auth->ssoClientId,
            'client_secret' => $auth->ssoClientSecret,
            'scopes' => $auth->ssoScopes,
            'username_claim' => $auth->ssoUsernameClaim,
            'groups_claim' => $auth->ssoGroupsClaim,
            'use_pkce' => $auth->ssoUsePkce,
            'max_age' => $auth->ssoMaxAge,
            'force_authn' => false,
            'form_post' => $auth->ssoFormPost,
            'use_par' => $auth->ssoUsePar,
            'signed_request' => $auth->ssoSignedRequest,
            'request_uri_base' => $auth->ssoRequestByReference && $baseUrl !== ''
                ? $baseUrl . '/api/sso/oidc/request' : '',
            'jarm' => $auth->ssoJarm,
            'dpop' => $auth->ssoDpop,
            'required_acr' => $auth->ssoRequiredAcr,
            'extra_params' => $auth->ssoExtraParams,
            'claims_request' => $auth->ssoClaimsRequest,
            'graph_overage' => $auth->ssoGraphOverage,
            'token_auth_method' => $auth->ssoTokenAuthMethod,
            'assertion_alg' => $auth->ssoAssertionAlg,
            'private_key' => $auth->ssoPrivateKey,
            'private_key_id' => $auth->ssoPrivateKeyId,
            'tls_cert' => $auth->ssoMtlsCert,
            'tls_key' => $auth->ssoMtlsKey,
            'redirect_uri' => $baseUrl !== '' ? $baseUrl . '/api/sso/oidc/callback' : '',
        ]);
    }

    /**
     * @param array $cfg issuer, client_id, client_secret, scopes[], username_claim,
     *                    groups_claim, redirect_uri, use_pkce
     */
    public function __construct(array $cfg)
    {
        $this->issuer = (string)($cfg['issuer'] ?? '');
        $this->clientId = (string)($cfg['client_id'] ?? '');
        $this->clientSecret = (string)($cfg['client_secret'] ?? '');
        $this->scopes = $cfg['scopes'] ?? ['openid', 'email', 'profile'];
        $this->usernameClaim = (string)($cfg['username_claim'] ?? 'preferred_username');
        $this->groupsClaim = (string)($cfg['groups_claim'] ?? 'groups');
        $this->redirectUri = (string)($cfg['redirect_uri'] ?? '');
        $this->usePkce = (bool)($cfg['use_pkce'] ?? true);
        $this->maxAge = max(0, (int)($cfg['max_age'] ?? 0));
        $this->forceAuthn = (bool)($cfg['force_authn'] ?? false);
        $this->formPost = (bool)($cfg['form_post'] ?? false);
        $this->requiredAcr = array_values(array_filter(array_map(
            'strval',
            (array)($cfg['required_acr'] ?? [])
        )));
        $this->extraParams = self::parseExtraParams((string)($cfg['extra_params'] ?? ''));
        $claims = trim((string)($cfg['claims_request'] ?? ''));
        $this->claimsRequest = $claims === '' ? '' : (self::claimsRequest($claims)
            ?? throw new \RuntimeException('OIDC: the requested claims are not a valid claims request'));
        $this->graphOverage = (bool)($cfg['graph_overage'] ?? false);
        $this->usePar = (bool)($cfg['use_par'] ?? false);
        $this->signedRequest = (bool)($cfg['signed_request'] ?? false);
        $this->requestUriBase = (string)($cfg['request_uri_base'] ?? '');
        $this->jarm = (bool)($cfg['jarm'] ?? false);
        $this->useDpop = (bool)($cfg['dpop'] ?? false);
        $this->clientAuth = new ClientAuth([
            'client_id' => $this->clientId,
            'client_secret' => $this->clientSecret,
            'token_auth_method' => $cfg['token_auth_method'] ?? 'auto',
            'assertion_alg' => $cfg['assertion_alg'] ?? '',
            'private_key' => $cfg['private_key'] ?? '',
            'private_key_id' => $cfg['private_key_id'] ?? '',
            'tls_cert' => $cfg['tls_cert'] ?? '',
            'tls_key' => $cfg['tls_key'] ?? '',
        ]);
        // Namespace the in-flight session keys (state/nonce/verifier/return) by
        // provider so two concurrent logins to different providers in one browser
        // session cannot overwrite each other's single-use anti-replay material.
        $provider = (string)($cfg['provider'] ?? '');
        $this->sessionPrefix = 'sso_oidc_' . ($provider === '' ? '' : substr(hash('sha256', $provider), 0, 16) . '_');

        // Pull in the composer-vendored firebase/php-jwt (Makefile post-extract).
        if (!class_exists(\Firebase\JWT\JWT::class)) {
            require_once __DIR__ . '/../vendor/autoload.php';
        }

        // issuer MUST be https -- no downgrade, ever.
        if (stripos($this->issuer, 'https://') !== 0) {
            throw new \RuntimeException('OIDC issuer must be an https URL');
        }
        JWT::$leeway = self::LEEWAY;
    }

    /**
     * @param string $loginHint the address the person typed on the sign-in page, so the
     *        IdP can skip asking for it again (OIDC Core 3.1.2.1); only a plain address
     *        is passed on
     */
    public function startLogin(string $returnUrl, string $loginHint = ''): string
    {
        $disco = $this->discover();

        $state = $this->randomToken();
        $nonce = $this->randomToken();
        $this->lastState = $state;
        // Everything the callback needs, under this login's own state: two logins in
        // flight at the same provider (a VPN one next to a WebGUI one, a second tab)
        // must not overwrite each other's.
        $flight = [
            'nonce' => $nonce,
            'return' => ReturnUrl::sanitize($returnUrl),
            'verifier' => '',
            'dpop' => '',
            'ts' => time(),
        ];

        $params = [
            'response_type' => 'code',
            'client_id' => $this->clientId,
            'redirect_uri' => $this->redirectUri,
            'scope' => implode(' ', $this->scopes),
            'state' => $state,
            'nonce' => $nonce,
        ];

        if ($this->usePkce) {
            $verifier = $this->randomToken(64);
            $flight['verifier'] = $verifier;
            $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
            $params['code_challenge'] = $challenge;
            $params['code_challenge_method'] = 'S256';
        }
        $loginHint = \OPNsense\SSO\HomeRealm::loginHint($loginHint);
        if ($loginHint !== '') {
            $params['login_hint'] = $loginHint;
        }
        if ($this->maxAge > 0) {
            // Ask the IdP to re-authenticate anyone whose session there is older than
            // this. The answer -- auth_time -- is checked back in validateIdToken.
            $params['max_age'] = (string)$this->maxAge;
        }
        if ($this->formPost) {
            // Keep the code out of the URL (browser history, Referer, proxy logs).
            $params['response_mode'] = 'form_post';
        }
        if ($this->jarm) {
            // The same transport, the response signed by the IdP (JARM).
            $params['response_mode'] = $this->formPost ? 'form_post.jwt' : 'query.jwt';
        }
        if (!empty($this->requiredAcr)) {
            // Ask for the context we are going to insist on in validateIdToken. Order is
            // the preference order per OIDC Core; the check accepts any of them.
            $params['acr_values'] = implode(' ', $this->requiredAcr);
        }
        if ($this->claimsRequest !== '') {
            // Individual claims no scope covers (OIDC Core section 5.5).
            $params['claims'] = $this->claimsRequest;
        }
        if ($this->useDpop) {
            // Bind the code to this login's DPoP key from the start (RFC 9449 section 10):
            // a code stolen on the way back cannot be redeemed without the key. The key
            // waits in the session for the callback.
            $dpop = new DPoP();
            $flight['dpop'] = $dpop->privateKeyPem();
            $params['dpop_jkt'] = $dpop->thumbprint();
        }
        $this->storeFlight($state, $flight);
        // Operator extras (prompt, login_hint, ui_locales...). parseExtra
        // already dropped anything that would overwrite a parameter we depend on.
        $params += $this->extraParams;
        if ($this->forceAuthn) {
            // max_age alone lets through whoever signed in minutes ago -- or whoever sits
            // down at their browser. Next to what the operator asks for (consent...), but
            // never next to "none", which would ask for the opposite.
            $asked = preg_split('/\s+/', (string)($params['prompt'] ?? ''), -1, PREG_SPLIT_NO_EMPTY) ?: [];
            $params['prompt'] = implode(' ', array_unique(array_merge(['login'], array_diff($asked, ['none']))));
        }
        if ($this->signedRequest) {
            $params = $this->requestObject($disco, $params);
        }

        if ($this->usePar($disco)) {
            return $disco['authorization_endpoint'] . '?' . http_build_query([
                'client_id' => $this->clientId,
                'request_uri' => $this->pushAuthorizationRequest($disco, $params),
            ]);
        }
        if (isset($params['request']) && $this->requestUriBase !== '') {
            // By reference (RFC 9101 section 5.2): the IdP fetches the object from us, and
            // the browser URL carries a short link instead of the whole JWT. PAR, above,
            // does the same job without the IdP calling back, so it wins when both are on.
            $params['request_uri'] = $this->requestUriBase . '?id=' . RequestObjectStore::put($params['request']);
            unset($params['request']);
        }
        return $disco['authorization_endpoint'] . '?' . http_build_query($params);
    }

    /**
     * Wrap the authorization request in a signed request object (JAR, RFC 9101).
     *
     * Every parameter -- redirect_uri, scope, state, nonce, PKCE challenge, acr_values --
     * travels inside a JWT signed with the client key, so nothing between the firewall and
     * the IdP can alter it, and the IdP knows it was this client that asked. PAR already
     * keeps the request off the browser; JAR proves its origin as well, and the two
     * combine (the request object is what gets pushed).
     *
     * client_id, response_type and scope are repeated in the clear: RFC 9101 needs only
     * client_id, but OIDC Core 6.1 has the IdP check the other two against the object.
     *
     * @param array<string,string> $params
     * @return array<string,string>
     */
    private function requestObject(array $disco, array $params): array
    {
        $now = time();
        $object = $params + [
            'iss' => $this->clientId,
            'aud' => (string)$disco['issuer'],
            'iat' => $now,
            'nbf' => $now,
            'exp' => $now + 300,
            'jti' => $this->randomToken(16),
        ];
        return [
            'client_id' => $this->clientId,
            'response_type' => $params['response_type'],
            'scope' => $params['scope'],
            'request' => $this->clientAuth->signAsClient($object, ['typ' => 'oauth-authz-req+jwt']),
        ];
    }

    /**
     * Should this request be pushed to the IdP instead of sent through the browser?
     *
     * On when the operator asked, and on when the IdP says it will take nothing else.
     * Never on merely because the endpoint exists: PAR is an authenticated back-channel
     * call, so a misconfigured client secret would turn every login into a failure at a
     * point where the ordinary flow works fine.
     */
    private function usePar(array $disco): bool
    {
        if (empty($disco['pushed_authorization_request_endpoint'])) {
            if ($this->usePar) {
                \OPNsense\SSO\Syslog::write(LOG_WARNING, sprintf(
                    "os-sso oidc: PAR is on for '%s' but its IdP publishes no "
                    . 'pushed_authorization_request_endpoint: the request goes through the browser',
                    $this->issuer
                ));
            }
            return false;
        }
        return $this->usePar || !empty($disco['require_pushed_authorization_requests']);
    }

    /**
     * Push the authorization request and return the request_uri that stands for it
     * (RFC 9126).
     *
     * The parameters travel over an authenticated back channel instead of through the
     * user's browser, so what reaches the address bar is a client id and an opaque
     * reference. Nothing in between -- history, a Referer, a proxy log, a shoulder --
     * sees the redirect_uri, the scopes, the state or the PKCE challenge, and nothing
     * can alter them on the way: the IdP already has the request it will honour.
     */
    private function pushAuthorizationRequest(array $disco, array $params): string
    {
        $endpoint = (string)$disco['pushed_authorization_request_endpoint'];
        $response = $this->postToEndpoint($disco, $endpoint, $params);
        $requestUri = (string)($response['request_uri'] ?? '');
        // "urn:ietf:params:oauth:request_uri:<reference>" per the RFC; anything else is
        // not something to put in front of the user.
        if (stripos($requestUri, 'urn:') !== 0) {
            throw new \RuntimeException('OIDC: the pushed authorization request returned no usable request_uri');
        }
        return $requestUri;
    }

    /**
     * The OIDC "claims" request parameter (OIDC Core section 5.5), as compact JSON, or
     * null when $json is not one: a JSON object whose only members are "id_token" and
     * "userinfo", each an object naming claims. Anything else would reach the IdP as a
     * request it either rejects or, worse, half-understands.
     */
    public static function claimsRequest(string $json): ?string
    {
        $decoded = json_decode($json, true);
        if (!is_array($decoded) || $decoded === [] || array_is_list($decoded)) {
            return null;
        }
        foreach ($decoded as $member => $claims) {
            if (
                !in_array($member, ['id_token', 'userinfo'], true)
                || !is_array($claims)
                || (array_is_list($claims) && $claims !== [])
            ) {
                return null;
            }
        }
        $compact = json_encode(json_decode($json), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        return $compact === false ? null : $compact;
    }

    /**
     * Parse the operator's "key=value, key=value" extras.
     *
     * Anything that carries the security of the flow -- the ones minted per login,
     * the client identity, the redirect target -- is refused: an extra parameter is a
     * convenience, never a way to rewrite the ceremony.
     *
     * @return array<string,string>
     */
    private static function parseExtraParams(string $spec): array
    {
        static $reserved = [
            'response_type', 'response_mode', 'client_id', 'redirect_uri', 'scope',
            'state', 'nonce', 'code_challenge', 'code_challenge_method', 'max_age',
            // acr_values belongs to the "Required authentication context" setting, which
            // also verifies the acr that comes back. Requesting one here and not
            // checking it is how you end up believing MFA is enforced when it is not.
            'acr_values',
            // claims has its own field, which validates the JSON.
            'claims',
            // dpop_jkt names the key this login generated; any other would break DPoP.
            'dpop_jkt',
        ];
        $out = [];
        foreach (preg_split('/[,\r\n]+/', $spec) ?: [] as $pair) {
            $parts = explode('=', trim($pair), 2);
            if (count($parts) !== 2) {
                continue;
            }
            $key = trim($parts[0]);
            $value = trim($parts[1]);
            if ($key === '' || $value === '' || in_array(strtolower($key), $reserved, true)) {
                continue;
            }
            $out[$key] = $value;
        }
        return $out;
    }

    public function handleCallback(array $request): NormalizedIdentity
    {
        if ($this->jarm) {
            // Everything below reads the verified claims, never the raw query.
            $request = $this->decodeJarm($this->discover(), $request);
        }
        // Snapshot AND clear all single-use material up front, so a failure midway
        // can never leave reusable state/nonce/verifier behind in the session.
        // state: anti-CSRF, single use -- the flight it names is taken out whatever
        // happens next.
        $flight = $this->takeFlight((string)($request['state'] ?? ''));
        if ($flight === null) {
            throw new \RuntimeException('OIDC: state mismatch (possible CSRF)');
        }
        $sessionNonce = (string)$flight['nonce'];
        $verifier = (string)$flight['verifier'];
        $dpopKey = (string)$flight['dpop'];
        $this->returnUrl = (string)$flight['return'];
        $disco = $this->discover();
        // Before the error branch: an error response names its issuer too (RFC 9207).
        $this->assertResponseIssuer($disco, $request);
        if (!empty($request['error'])) {
            throw new \RuntimeException('OIDC: IdP returned error: ' . (string)$request['error']);
        }
        $code = (string)($request['code'] ?? '');
        if ($code === '') {
            throw new \RuntimeException('OIDC: missing authorization code');
        }

        // The key this login started with (the code is bound to it); a fresh one only
        // for a login begun before DPoP was turned on, which an IdP binding codes refuses.
        $this->dpop = $this->useDpop ? new DPoP($dpopKey) : null;
        $tokens = $this->exchangeCode($disco, $code, $verifier);
        $idToken = (string)($tokens['id_token'] ?? '');
        if ($idToken === '') {
            throw new \RuntimeException('OIDC: token response had no id_token');
        }

        $claims = $this->validateIdToken($disco, $idToken, $sessionNonce, (string)($tokens['access_token'] ?? ''));
        $this->lastIdToken = $idToken; // keep for RP-initiated logout (id_token_hint)
        // The IdP's own session id, when it publishes one: what a back-channel logout
        // names, and more precise than the subject (one user, several sessions).
        $this->lastSid = isset($claims->sid) && is_scalar($claims->sid) ? (string)$claims->sid : '';
        $this->lastRefreshToken = is_string($tokens['refresh_token'] ?? null) ? $tokens['refresh_token'] : '';

        return $this->identityFrom($disco, (array)$claims, $tokens);
    }

    /**
     * Ask the IdP whether it still stands behind a session, with the refresh token the
     * login received (RFC 6749 section 6), and read the identity it vouches for now.
     *
     * @param string $refreshToken the token recorded with the session
     * @param string $dpopKey the DPoP key the login used, '' without DPoP: a refresh
     *        token bound to a key is only honoured with a proof by that key
     * @return array{refresh_token:string,identity:?NormalizedIdentity,error:string} the
     *         token to keep (rotated, or the same one), and the identity when the IdP sent
     *         one back (an ID token or a userinfo answer), null when it only renewed
     *         tokens. "error" says why there is none when userinfo should have given it:
     *         that is no answer, not an IdP that still stands behind the session.
     *         The caller compares its subject with the session's (OIDC Core section
     *         12.2): one naming anyone else means the session is not this user's any more
     * @throws OidcErrorResponse when the IdP refuses: "invalid_grant" means the session
     *         or the account is gone there
     * @throws \RuntimeException when it cannot be asked, or answers inconsistently
     */
    public function refresh(string $refreshToken, string $dpopKey): array
    {
        if ($refreshToken === '') {
            throw new \RuntimeException('OIDC: no refresh token to revalidate with');
        }
        $disco = $this->discover();
        // The new access token is bound to the same key, so userinfo wants its proof too.
        $this->dpop = $dpopKey !== '' ? new DPoP($dpopKey) : null;
        $tokens = $this->tokenRequest(
            $disco,
            ['grant_type' => 'refresh_token', 'refresh_token' => $refreshToken],
            $this->dpop
        );
        $kept = is_string($tokens['refresh_token'] ?? null) && $tokens['refresh_token'] !== ''
            ? $tokens['refresh_token'] : $refreshToken;

        $claims = null;
        $idToken = (string)($tokens['id_token'] ?? '');
        if ($idToken !== '') {
            $claims = (array)$this->validateIdToken($disco, $idToken, null, (string)($tokens['access_token'] ?? ''));
        } elseif (!empty($tokens['access_token']) && !empty($disco['userinfo_endpoint'])) {
            // No new ID token: the userinfo answer is the identity, subject included.
            $claims = $this->fetchUserInfo(
                $disco,
                (string)$tokens['access_token'],
                (string)($tokens['token_type'] ?? '')
            );
            if ($claims === null || $claims === []) {
                return [
                    'refresh_token' => $kept,
                    'identity' => null,
                    'error' => 'OIDC: no ID token, and no usable userinfo answer',
                ];
            }
            $tokens['access_token'] = ''; // already used, nothing to enrich from
        }
        if ($claims === null) {
            return ['refresh_token' => $kept, 'identity' => null, 'error' => ''];
        }
        return [
            'refresh_token' => $kept,
            'identity' => $this->identityFrom($disco, $claims, $tokens),
            'error' => '',
        ];
    }

    /**
     * Begin a device authorization (RFC 8628 section 3.1): for a client with no browser,
     * the IdP hands out a code the user enters on another device.
     *
     * @return array{device_code:string,user_code:string,verification_uri:string,
     *         verification_uri_complete:string,expires_in:int,interval:int}
     */
    public function startDeviceAuthorization(): array
    {
        $disco = $this->discover();
        $endpoint = (string)($disco['device_authorization_endpoint'] ?? '');
        if ($endpoint === '') {
            throw new \RuntimeException('OIDC: the IdP publishes no device_authorization_endpoint');
        }
        if (stripos($endpoint, 'https://') !== 0) {
            throw new \RuntimeException('OIDC: refusing a non-https device_authorization_endpoint');
        }
        $json = $this->postToEndpoint($disco, $endpoint, ['scope' => implode(' ', (array)$this->scopes)]);
        foreach (['device_code', 'user_code', 'verification_uri'] as $field) {
            if (!is_string($json[$field] ?? null) || $json[$field] === '') {
                throw new \RuntimeException('OIDC: the device authorization response has no ' . $field);
            }
        }
        $complete = is_string($json['verification_uri_complete'] ?? null) ? $json['verification_uri_complete'] : '';
        foreach (array_filter([$json['verification_uri'], $complete]) as $uri) {
            if (stripos($uri, 'https://') !== 0) {
                throw new \RuntimeException('OIDC: refusing a non-https verification URI');
            }
        }
        return [
            'device_code' => $json['device_code'],
            'user_code' => $json['user_code'],
            'verification_uri' => $json['verification_uri'],
            'verification_uri_complete' => $complete,
            'expires_in' => max(60, min(1800, (int)($json['expires_in'] ?? 600))),
            'interval' => max(5, (int)($json['interval'] ?? 5)),
        ];
    }

    /**
     * Ask whether the user has approved a device authorization yet (RFC 8628 3.4).
     *
     * @return array{status:string,identity:?NormalizedIdentity} "authorization_pending"
     *         or "slow_down" (ask again later, slower for the latter), or "ok" with the
     *         identity read from the ID token it brought
     * @throws OidcErrorResponse when the IdP says no for good (access_denied,
     *         expired_token)
     */
    public function pollDeviceAuthorization(string $deviceCode): array
    {
        $disco = $this->discover();
        try {
            $tokens = $this->tokenRequest($disco, [
                'grant_type' => 'urn:ietf:params:oauth:grant-type:device_code',
                'device_code' => $deviceCode,
            ]);
        } catch (OidcErrorResponse $e) {
            if (in_array($e->error, ['authorization_pending', 'slow_down'], true)) {
                return ['status' => $e->error, 'identity' => null];
            }
            throw $e;
        }
        $idToken = (string)($tokens['id_token'] ?? '');
        if ($idToken === '') {
            throw new \RuntimeException('OIDC: the device grant returned no id_token');
        }
        // No authorization request, so no nonce to match (as for a refresh).
        $claims = $this->validateIdToken($disco, $idToken, null, (string)($tokens['access_token'] ?? ''));
        $this->lastIdToken = $idToken;
        $this->lastSid = isset($claims->sid) && is_scalar($claims->sid) ? (string)$claims->sid : '';
        return ['status' => 'ok', 'identity' => $this->identityFrom($disco, (array)$claims, $tokens)];
    }

    /**
     * The identity behind verified claims: enriched from userinfo when there is an
     * access token to ask with, and past Entra's group overage.
     */
    private function identityFrom(array $disco, array $claims, array $tokens): NormalizedIdentity
    {
        // Optionally enrich from userinfo (groups/email often live there).
        $merged = $claims;
        $userInfo = [];
        if (!empty($tokens['access_token']) && !empty($disco['userinfo_endpoint'])) {
            $userInfo = $this->fetchUserInfo(
                $disco,
                (string)$tokens['access_token'],
                (string)($tokens['token_type'] ?? '')
            );
            if (!empty($userInfo)) {
                // OIDC Core §5.3.2: the UserInfo `sub` MUST exactly match the ID
                // token `sub`; otherwise the response MUST NOT be used. Without this
                // a substituted/mixed-up access token could enrich (and override)
                // our authorization claims with a different subject's data.
                $idSub = (string)($claims['sub'] ?? '');
                if ($idSub === '' || !hash_equals($idSub, (string)($userInfo['sub'] ?? ''))) {
                    throw new \RuntimeException('OIDC: userinfo sub mismatch (response rejected)');
                }
                $merged = array_merge($merged, $userInfo);
            }
        }

        // Entra ID replaces the groups with a pointer past ~200 of them; follow it.
        $merged = $this->resolveGroupOverage($disco, $merged);

        $identity = $this->toIdentity($merged);
        // No groups because the source that has them did not answer, or because the token
        // only points at them and nobody followed: unknown, which is not "none".
        $identity->groupsUnknown = ClaimPath::get($merged, $this->groupsClaim) === null
            && ($userInfo === null || self::pointsAtGroups($merged, $this->groupsClaim));
        return $identity;
    }

    /**
     * The `state` inside a JARM response, unverified, '' when there is none.
     *
     * Only to find the in-flight login it belongs to before the provider -- and so the
     * keys to verify with -- is known. Nothing is trusted from it: the same value in a
     * plain response comes straight from an attacker-controllable URL, and decodeJarm()
     * verifies the JWT before the state is compared with the session.
     */
    public static function peekJarmState(string $jwt): string
    {
        $parts = explode('.', $jwt);
        if (count($parts) !== 3) {
            return '';
        }
        $claims = json_decode((string)base64_decode(strtr($parts[1], '-_', '+/')), true);
        return is_array($claims) && is_string($claims['state'] ?? null) ? $claims['state'] : '';
    }

    /**
     * Verify a JARM authorization response and return its claims (code, state, iss...).
     *
     * Signed by the IdP with the keys and algorithms it publishes for that purpose; `iss`
     * must be the discovered issuer, `aud` this client, and `exp` present -- an unexpiring
     * response could be replayed. With JARM on, a response that is not a signed JWT is
     * refused rather than read the plain way: that would be a downgrade anyone on the path
     * could choose. An encrypted (JWE) response is refused too: os-sso holds no key for it.
     *
     * @return array<string,mixed>
     */
    private function decodeJarm(array $disco, array $request): array
    {
        $jwt = (string)($request['response'] ?? '');
        if ($jwt === '' || substr_count($jwt, '.') !== 2) {
            throw new \RuntimeException('OIDC: JARM is on, but the authorization response is not a signed JWT');
        }
        $this->assertAsymmetricAlg($jwt, 'authorization response');
        $field = 'authorization_signing_alg_values_supported';
        try {
            $claims = JWT::decode($jwt, $this->jwks($disco, false, $jwt, $field));
        } catch (\UnexpectedValueException $e) {
            if (stripos($e->getMessage(), 'kid') === false) {
                throw $e;
            }
            $claims = JWT::decode($jwt, $this->jwks($disco, true, $jwt, $field));
        }
        if (!isset($claims->iss) || $claims->iss !== $disco['issuer']) {
            throw new \RuntimeException('OIDC: the signed authorization response comes from another issuer');
        }
        if (!in_array($this->clientId, (array)($claims->aud ?? []), true)) {
            throw new \RuntimeException('OIDC: the signed authorization response is not for this client');
        }
        if (!isset($claims->exp)) {
            throw new \RuntimeException('OIDC: the signed authorization response has no exp');
        }
        $out = [];
        foreach ((array)$claims as $name => $value) {
            if (is_scalar($value)) {
                $out[$name] = (string)$value;
            }
        }
        return $out;
    }

    /**
     * The authorization response must come from the IdP we sent the user to (RFC 9207).
     *
     * With several providers configured, a mix-up attack swaps one IdP's response for
     * another's, so that a code minted by a provider the attacker controls is redeemed
     * at an honest one, or the reverse. The state already ties the response to the
     * provider this login was started with; the `iss` parameter is the IdP saying so
     * itself. When it is sent it must be the discovered issuer exactly, and when the IdP
     * declares it always sends one (authorization_response_iss_parameter_supported), a
     * response without it is refused -- something stripped it.
     */
    private function assertResponseIssuer(array $disco, array $response): void
    {
        if (array_key_exists('iss', $response)) {
            if (!is_string($response['iss']) || $response['iss'] !== $disco['issuer']) {
                throw new \RuntimeException('OIDC: the authorization response comes from another issuer (RFC 9207)');
            }
            return;
        }
        if (!empty($disco['authorization_response_iss_parameter_supported'])) {
            throw new \RuntimeException(
                'OIDC: the authorization response has no iss, which this IdP always sends (RFC 9207)'
            );
        }
    }

    /* ---- Entra ID group overage ---------------------------------------- */

    /** Microsoft's own Graph hosts, per national cloud. Nothing else is called. */
    private const GRAPH_HOSTS = [
        'graph.microsoft.com',
        'graph.microsoft.us',
        'dod-graph.microsoft.us',
        'graph.microsoft.de',
        'microsoftgraph.chinacloudapi.cn',
    ];

    /** Pages of getMemberObjects to follow (999 ids each). */
    private const MAX_OVERAGE_PAGES = 10;

    /**
     * Fill in the groups claim when the IdP sent a pointer instead of the groups.
     *
     * Entra ID stops emitting `groups` once a user is in more than roughly 200 of them
     * and substitutes `_claim_names` / `_claim_sources`, naming a Microsoft Graph
     * endpoint to ask instead. Nothing in the token says "this user has no groups" -- the
     * claim is simply absent -- so without following it the most heavily grouped users in
     * a tenant, typically the administrators, arrive with nothing and are refused by the
     * required-groups gate for a reason no log explains.
     *
     * Best-effort on purpose: a failure here leaves the claim absent, which means fewer
     * privileges and not more, and says so at WARNING level. Off unless the operator
     * enabled it, since it needs an application permission and admin consent at the
     * tenant.
     */
    private function resolveGroupOverage(array $disco, array $claims): array
    {
        if (!$this->graphOverage) {
            return $claims;
        }
        $endpoint = self::overageEndpoint($claims, $this->groupsClaim);
        if ($endpoint === '') {
            return $claims; // the ordinary case: the groups were in the token
        }
        try {
            $groups = $this->fetchOverageGroups($disco, $endpoint);
        } catch (\Throwable $e) {
            \OPNsense\SSO\Syslog::write(LOG_WARNING, 'os-sso oidc: cannot resolve the group overage claim: ' . $e->getMessage());
            return $claims;
        }
        \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf(
            'os-sso oidc: resolved %d group(s) from the Entra overage claim',
            count($groups)
        ));
        $claims[$this->groupsClaim] = $groups;
        return $claims;
    }

    /** Whether the token says the groups are elsewhere (Entra's overage claim). */
    private static function pointsAtGroups(array $claims, string $groupsClaim): bool
    {
        $names = (array)($claims['_claim_names'] ?? []);
        return isset($names[$groupsClaim]) || isset($names['groups']);
    }

    /**
     * The Graph endpoint an overage claim points at, '' when there is none.
     *
     * Pinned to Microsoft's own Graph hosts. The claim is carried by a token whose
     * signature we verified, so it is the IdP's word -- but this is where an app-only
     * access token with directory-read permission is about to be sent, and a
     * multi-tenant service is not the right thing to let choose that destination.
     */
    private static function overageEndpoint(array $claims, string $groupsClaim): string
    {
        $names = (array)($claims['_claim_names'] ?? []);
        $sources = (array)($claims['_claim_sources'] ?? []);
        if (empty($names) || empty($sources)) {
            return '';
        }
        // The configured claim name first, then Entra's own spelling.
        $key = '';
        foreach ([$groupsClaim, 'groups'] as $candidate) {
            if ($candidate !== '' && isset($names[$candidate]) && is_scalar($names[$candidate])) {
                $key = (string)$names[$candidate];
                break;
            }
        }
        if ($key === '' || !isset($sources[$key])) {
            return '';
        }
        $endpoint = (string)(((array)$sources[$key])['endpoint'] ?? '');
        $host = strtolower((string)(parse_url($endpoint, PHP_URL_HOST) ?? ''));
        if (stripos($endpoint, 'https://') !== 0 || !in_array($host, self::GRAPH_HOSTS, true)) {
            if ($endpoint !== '') {
                \OPNsense\SSO\Syslog::write(LOG_WARNING, sprintf(
                    'os-sso oidc: refusing an overage endpoint outside Microsoft Graph (%s)',
                    preg_replace('/[^\x20-\x7e]/', '', $endpoint)
                ));
            }
            return '';
        }
        return $endpoint;
    }

    /**
     * Ask Graph for the user's group memberships, as object ids.
     *
     * An app-only token, not the user's: the access token from the code exchange is
     * scoped to whatever resource the login asked for, which is not Graph, and cannot be
     * exchanged for one. So the client authenticates itself again -- with the same
     * method, secret, assertion or certificate as everything else -- and asks on its own
     * behalf. That needs the application permission GroupMember.Read.All (or
     * Directory.Read.All) with admin consent at the tenant.
     *
     * getMemberObjects returns ids, which is also what the non-overage `groups` claim
     * holds on Entra, so the group map stays written the same way either side of the
     * threshold.
     *
     * @return string[]
     */
    private function fetchOverageGroups(array $disco, string $endpoint): array
    {
        $host = strtolower((string)parse_url($endpoint, PHP_URL_HOST));
        $token = $this->tokenRequest($disco, [
            'grant_type' => 'client_credentials',
            'scope' => 'https://' . $host . '/.default',
        ]);
        $accessToken = (string)($token['access_token'] ?? '');
        if ($accessToken === '') {
            throw new \RuntimeException('the client-credentials grant returned no access token');
        }

        $headers = [
            'Authorization: Bearer ' . $accessToken,
            'Content-Type: application/json',
            'Accept: application/json',
        ];
        $groups = [];
        $url = $endpoint;
        for ($page = 0; $page < self::MAX_OVERAGE_PAGES && $url !== ''; $page++) {
            $json = json_decode($this->curl($url, '{"securityEnabledOnly":false}', $headers), true);
            if (!is_array($json)) {
                throw new \RuntimeException('Graph returned a response that is not JSON');
            }
            foreach ((array)($json['value'] ?? []) as $id) {
                if (is_scalar($id) && (string)$id !== '') {
                    $groups[] = (string)$id;
                }
            }
            $next = (string)($json['@odata.nextLink'] ?? '');
            // Paging must not walk off the host we pinned.
            $url = ($next !== '' && strcasecmp((string)(parse_url($next, PHP_URL_HOST) ?? ''), $host) === 0)
                ? $next
                : '';
        }
        if ($url !== '') {
            \OPNsense\SSO\Syslog::write(LOG_WARNING, sprintf(
                'os-sso oidc: stopped following the group overage after %d pages',
                self::MAX_OVERAGE_PAGES
            ));
        }
        return array_values(array_unique($groups));
    }

    public function consumeReturnUrl(): string
    {
        $url = $this->returnUrl;
        $this->returnUrl = '/';
        return ReturnUrl::sanitize($url);
    }

    /** How long an unfinished login stays redeemable, and how many may be in flight. */
    private const FLIGHT_TTL = 600;
    private const FLIGHT_MAX = 5;

    /**
     * Keep one login's single-use material, keyed by its state.
     *
     * Bounded like the controller's flow records: /login is pre-auth, so expired
     * entries go on every write and only the newest FLIGHT_MAX are kept.
     */
    private function storeFlight(string $state, array $flight): void
    {
        $key = $this->sessionPrefix . 'flights';
        $flights = is_array($_SESSION[$key] ?? null) ? $_SESSION[$key] : [];
        foreach ($flights as $known => $entry) {
            if (!is_array($entry) || time() - (int)($entry['ts'] ?? 0) > self::FLIGHT_TTL) {
                unset($flights[$known]);
            }
        }
        $flights[$state] = $flight;
        $_SESSION[$key] = array_slice($flights, -self::FLIGHT_MAX, null, true);
    }

    /** Single-use: the flight a returned state names, null when none (or expired). */
    private function takeFlight(string $state): ?array
    {
        $key = $this->sessionPrefix . 'flights';
        $flights = is_array($_SESSION[$key] ?? null) ? $_SESSION[$key] : [];
        $found = null;
        foreach ($flights as $known => $entry) {
            if ($state !== '' && hash_equals((string)$known, $state)) {
                $found = $entry;
                unset($flights[$known]);
            }
        }
        $_SESSION[$key] = $flights;
        if (!is_array($found) || time() - (int)($found['ts'] ?? 0) > self::FLIGHT_TTL) {
            return null;
        }
        return $found;
    }

    /** The refresh token of the last login, '' when the IdP issued none. */
    public function getLastRefreshToken(): string
    {
        return $this->lastRefreshToken;
    }

    /** The DPoP key of the last login (PEM), '' without DPoP: its tokens are bound to it. */
    public function getLastDpopKey(): string
    {
        return $this->dpop !== null ? $this->dpop->privateKeyPem() : '';
    }

    public function getLastIdToken(): string
    {
        return $this->lastIdToken;
    }

    /** The OIDC `state` minted by the last startLogin(); the controller keys its
     *  in-flight flow record by this so the callback can recover it by returned state. */
    public function getLastState(): string
    {
        return $this->lastState;
    }

    /** The configured issuer (the trust anchor a session is recorded against). */
    public function getIssuer(): string
    {
        return $this->issuer;
    }

    /** The IdP session id (`sid`) of the last validated ID token, '' if it had none. */
    public function getLastSessionId(): string
    {
        return $this->lastSid;
    }

    /**
     * Live view of what the IdP publishes, for the diagnostics page: the discovery
     * document plus what we derive from it. Fetches for real (cache aside), so a
     * failure here is the same failure a login would hit.
     */
    public function describe(): array
    {
        $disco = $this->discover();
        return $disco + [
            'signing_keys' => count($this->jwks($disco, false)),
            'token_auth_method' => $this->tokenAuthMethod($disco),
        ];
    }

    /**
     * Build the RP-initiated logout URL (OIDC RP-Initiated Logout 1.0): redirect
     * the browser here to end the session at the IdP. Returns '' if the IdP has no
     * end_session_endpoint (the caller then just does a local logout).
     */
    public function buildLogoutUrl(string $idTokenHint, string $postLogoutRedirect): string
    {
        $disco = $this->discover();
        if (empty($disco['end_session_endpoint'])) {
            return '';
        }
        $params = ['client_id' => $this->clientId];
        if ($idTokenHint !== '') {
            $params['id_token_hint'] = $idTokenHint;
        }
        if ($postLogoutRedirect !== '') {
            $params['post_logout_redirect_uri'] = $postLogoutRedirect;
        }
        return $disco['end_session_endpoint'] . '?' . http_build_query($params);
    }

    /**
     * Validate a back-channel logout token (OIDC Back-Channel Logout 1.0 section 2.6)
     * and return whose session it ends.
     *
     * This endpoint is unauthenticated by construction -- the IdP calls it server to
     * server, with no browser and no session -- so the token is the ONLY thing
     * standing between a stranger and "log everybody out". Every check below is a
     * requirement of that section, including the two negative ones: a logout token
     * must not carry a nonce (that would make an ID token usable here), and it must
     * carry the logout event (so a plain ID token, which has neither, is refused).
     *
     * @return array{sub:string,sid:string}
     */
    public function validateLogoutToken(string $jwt): array
    {
        $disco = $this->discover();
        $this->assertAsymmetricAlg($jwt);
        TokenType::allowOnly($jwt, [TokenType::LOGOUT, TokenType::GENERIC], 'OIDC logout');
        try {
            $claims = JWT::decode($jwt, $this->jwks($disco, false, $jwt));
        } catch (\UnexpectedValueException $e) {
            if (stripos($e->getMessage(), 'kid') === false) {
                throw $e;
            }
            $claims = JWT::decode($jwt, $this->jwks($disco, true, $jwt));
        }

        if (!isset($claims->iss) || $claims->iss !== $disco['issuer']) {
            throw new \RuntimeException('OIDC logout: issuer mismatch');
        }
        if (!in_array($this->clientId, (array)($claims->aud ?? []), true)) {
            throw new \RuntimeException('OIDC logout: audience does not contain client_id');
        }
        if (!isset($claims->iat) || (time() - (int)$claims->iat) > self::LOGOUT_TOKEN_TTL) {
            throw new \RuntimeException('OIDC logout: token is missing iat or too old');
        }
        if (isset($claims->nonce)) {
            throw new \RuntimeException('OIDC logout: a logout token must not carry a nonce');
        }
        $events = (array)($claims->events ?? []);
        if (!array_key_exists('http://schemas.openid.net/event/backchannel-logout', $events)) {
            throw new \RuntimeException('OIDC logout: token does not carry the backchannel-logout event');
        }
        $sub = isset($claims->sub) && is_scalar($claims->sub) ? (string)$claims->sub : '';
        $sid = isset($claims->sid) && is_scalar($claims->sid) ? (string)$claims->sid : '';
        if ($sub === '' && $sid === '') {
            throw new \RuntimeException('OIDC logout: token names neither sub nor sid');
        }
        $this->guardLogoutReplay(isset($claims->jti) && is_scalar($claims->jti) ? (string)$claims->jti : '');

        return ['sub' => $sub, 'sid' => $sid];
    }

    /**
     * The IdP session a front-channel logout names (OIDC Front-Channel Logout 1.0).
     *
     * The IdP renders our frontchannel_logout_uri in an iframe when a session ends on its
     * side -- the only logout Entra ID offers, which has no back-channel. Nothing signs
     * that request: per the spec, `iss` and `sid` in the query are the whole of it, and
     * `sid` (an unguessable IdP session id) is what makes it safe to honour. So `sid` is
     * required -- our session cookie is SameSite=Lax and never reaches a third-party
     * iframe, so without it there is nothing to identify -- while `iss`, when sent, must
     * be the discovered issuer exactly; when absent, the provider in the registered URL
     * already says which IdP this is.
     *
     * @param array<string,mixed> $query the request's query parameters
     * @return string the `sid` whose sessions are to end
     */
    public function frontChannelSid(array $query): string
    {
        $disco = $this->discover();
        $iss = $query['iss'] ?? null;
        $sid = $query['sid'] ?? null;
        if ($iss !== null && $iss !== $disco['issuer']) {
            throw new \RuntimeException('OIDC front-channel logout: issuer mismatch');
        }
        if (!is_string($sid) || preg_match('/^[\x21-\x7e]{1,255}$/D', $sid) !== 1) {
            throw new \RuntimeException(
                'OIDC front-channel logout: no usable sid (have the IdP send the session id with the request)'
            );
        }
        return $sid;
    }

    /**
     * Who may frame the front-channel logout page: the IdP's own origins (its issuer and
     * authorization endpoint), and nobody else.
     *
     * @return string[]
     */
    public function frontChannelOrigins(): array
    {
        $disco = $this->discover();
        $origins = [];
        foreach ([(string)$disco['issuer'], (string)($disco['authorization_endpoint'] ?? '')] as $url) {
            $origin = \OPNsense\SSO\HtmlPage::originOf($url);
            if ($origin !== '' && !in_array($origin, $origins, true)) {
                $origins[] = $origin;
            }
        }
        return $origins;
    }

    /** Accept each logout token's jti once, so a captured one cannot be re-fired. */
    private function guardLogoutReplay(string $jti): void
    {
        if ($jti === '') {
            return; // optional claim; the short iat window is what bounds it then
        }
        $dir = StateDir::path('oidc-logout');
        foreach (glob($dir . '/*.marker') ?: [] as $old) {
            if ((time() - (int)@filemtime($old)) > self::LOGOUT_TOKEN_TTL) {
                @unlink($old);
            }
        }
        $file = $dir . '/' . hash('sha256', $this->issuer . '|' . $jti) . '.marker';
        $fp = @fopen($file, 'x');
        if ($fp === false) {
            throw new \RuntimeException('OIDC logout: token replay detected');
        }
        fclose($fp);
        @chmod($file, 0600);
    }

    /* -------------------------------------------------------------------- */

    /**
     * ID token validation. firebase/php-jwt has already checked signature and
     * exp/nbf/iat by the time we read these. Everything below is OURS and each
     * line is load-bearing.
     *
     * @return object decoded, validated claims
     */
    private function validateIdToken(
        array $disco,
        string $idToken,
        ?string $sessionNonce,
        string $accessToken = ''
    ): object {
        // An OIDC ID token MUST be asymmetrically signed. decode() pins the key's
        // alg to the header alg (blocking alg-confusion), but would still accept a
        // symmetric HS* alg if the issuer's JWKS ever exposed an "oct" key -- so
        // reject HS*/none on the header up front, mirroring the JWT forward-auth path.
        $this->assertAsymmetricAlg($idToken);
        // A token declaring another kind (a logout token, an access token...) is not an
        // ID token, whatever its claims look like.
        TokenType::refuse($idToken, self::NOT_ID_TOKENS, 'OIDC id_token');
        // decode() enforces signature + exp/nbf/iat and rejects alg:none. The key
        // set carries each key's algorithm, so a JWKS public key can never be
        // abused as an HMAC secret (alg-confusion) -- we never pass a string key.
        try {
            $claims = JWT::decode($idToken, $this->jwks($disco, false, $idToken));
        } catch (\UnexpectedValueException $e) {
            // An unknown "kid" means the IdP likely rotated keys: refetch the JWKS
            // once, bypassing the cache, and retry. Signature failures (a different
            // exception) are NOT retried.
            if (stripos($e->getMessage(), 'kid') === false) {
                throw $e;
            }
            $claims = JWT::decode($idToken, $this->jwks($disco, true, $idToken));
        }

        if (!isset($claims->iss) || $claims->iss !== $disco['issuer']) {
            throw new \RuntimeException('OIDC: issuer mismatch');
        }
        $this->assertSubject($claims);
        $aud = (array)($claims->aud ?? []);
        if (!in_array($this->clientId, $aud, true)) {
            throw new \RuntimeException('OIDC: audience does not contain client_id');
        }
        // Per OIDC core: with multiple audiences, azp MUST be present and identify
        // this client. Without this a token minted for a different RP that merely
        // lists us in aud[] would be accepted.
        if (count($aud) > 1 && !isset($claims->azp)) {
            throw new \RuntimeException('OIDC: multi-audience token without azp');
        }
        if (isset($claims->azp) && $claims->azp !== $this->clientId) {
            throw new \RuntimeException('OIDC: azp does not match client_id');
        }
        // A refreshed ID token answers no authorization request, so it has no nonce to
        // match (OIDC Core section 12.2): null says so, and only a refresh passes it.
        $refreshed = $sessionNonce === null;
        if (!$refreshed && ($sessionNonce === '' || !hash_equals($sessionNonce, (string)($claims->nonce ?? '')))) {
            throw new \RuntimeException('OIDC: nonce mismatch (possible replay)');
        }
        // OIDC Core requires exp (and iat) on an ID token. decode() only enforces
        // exp WHEN present, so a token minted/replayed without exp would never
        // expire -- require both explicitly.
        if (!isset($claims->exp)) {
            throw new \RuntimeException('OIDC: ID token has no exp claim');
        }
        if (!isset($claims->iat)) {
            throw new \RuntimeException('OIDC: ID token has no iat claim');
        }
        // We asked for a recent authentication; check we got one. The IdP MUST return
        // auth_time when max_age was requested, so a missing claim is a failure, not
        // an excuse to accept a session of unknown age.
        // Not on a refresh: it carries the ORIGINAL authentication time on purpose, and
        // max_age bounds how old a login may be, not how long its session lasts.
        if ($this->maxAge > 0 && !$refreshed) {
            if (!isset($claims->auth_time)) {
                throw new \RuntimeException('OIDC: max_age requested but the ID token has no auth_time');
            }
            if ((time() - (int)$claims->auth_time) > $this->maxAge + self::LEEWAY) {
                throw new \RuntimeException('OIDC: the IdP authentication is older than the configured max_age');
            }
        }
        // We asked the IdP for a particular authentication context; check we got it.
        $this->assertAcr($claims);
        // at_hash binds the ID token to the access token delivered with it. Without
        // it, an access token from another (attacker) session could be paired with a
        // genuine ID token and drive the userinfo enrichment below.
        $this->assertAtHash($idToken, $claims, $accessToken);

        return $claims;
    }

    /** OIDC Core requires a stable, non-empty subject of at most 255 ASCII bytes. */
    private function assertSubject(object $claims): void
    {
        if (
            !isset($claims->sub)
            || !is_string($claims->sub)
            || !preg_match('/^[\x20-\x7e]{1,255}$/D', $claims->sub)
        ) {
            throw new \RuntimeException('OIDC: ID token has no valid sub claim');
        }
    }

    /**
     * Enforce the configured authentication context class.
     *
     * Sending acr_values is a *voluntary* request per OIDC Core: an IdP that cannot, or
     * will not, honour it answers with an ordinary session and no error. So the request
     * on its own enforces nothing -- asking for an MFA context and never reading the
     * answer is exactly how an operator ends up believing MFA is required when it is
     * not. The returned acr is the only evidence there is, and a missing claim is a
     * failure rather than a reason to accept an authentication of unknown strength.
     *
     * acr is a single string per the spec, but IdPs have been seen returning a list;
     * accept either. The comparison is exact -- an acr is an identifier, not a level to
     * be ordered.
     */
    private function assertAcr(object $claims): void
    {
        if (empty($this->requiredAcr)) {
            return;
        }
        $got = [];
        foreach ((array)($claims->acr ?? []) as $value) {
            if (is_scalar($value)) {
                $got[] = (string)$value;
            }
        }
        foreach ($got as $value) {
            if (in_array($value, $this->requiredAcr, true)) {
                return;
            }
        }
        throw new \RuntimeException(sprintf(
            'OIDC: the ID token acr (%s) is none of the required values (%s)',
            $got !== [] ? implode(', ', $got) : 'absent',
            implode(', ', $this->requiredAcr)
        ));
    }

    /**
     * The hash at_hash is computed with: the one of the ID token's signature. RS/PS/ES
     * name its size; EdDSA does not, and Ed25519 -- the only curve accepted here -- signs
     * with SHA-512 (as OpenID Connect's errata and every EdDSA-signing IdP take it).
     */
    public static function atHashAlgorithm(string $alg): string
    {
        if ($alg === 'EdDSA' || $alg === 'Ed25519') {
            return 'sha512';
        }
        $bits = (int)substr($alg, -3);
        return in_array($bits, [384, 512], true) ? 'sha' . $bits : 'sha256';
    }

    /**
     * Verify at_hash when the ID token carries one: base64url of the left half of the
     * access token's hash, using the hash size of the token's own signing algorithm.
     */
    private function assertAtHash(string $idToken, object $claims, string $accessToken): void
    {
        if (!isset($claims->at_hash) || !is_string($claims->at_hash) || $accessToken === '') {
            return; // optional in the code flow; nothing to check against
        }
        $digest = hash(self::atHashAlgorithm(self::jwsAlg($idToken)), $accessToken, true);
        $expected = rtrim(strtr(base64_encode(substr($digest, 0, intdiv(strlen($digest), 2))), '+/', '-_'), '=');
        if (!hash_equals($expected, $claims->at_hash)) {
            throw new \RuntimeException('OIDC: at_hash does not match the access token');
        }
    }

    /** The "alg" of a JWS header, '' when unreadable. */
    private static function jwsAlg(string $jwt): string
    {
        $dot = strpos($jwt, '.');
        $header = $dot === false ? null
            : json_decode((string)base64_decode(strtr(substr($jwt, 0, $dot), '-_', '+/')), true);
        return is_array($header) ? (string)($header['alg'] ?? '') : '';
    }

    /**
     * Reject a non-asymmetric (or "none") signature by inspecting the JWS header alg
     * before verification. Everything the vendored lib supports other than the HS family
     * and "none" is asymmetric (RS, PS, ES, EdDSA), so an HS-prefixed or "none" alg is
     * the only thing to refuse here.
     *
     * @param string $what which token this is, for the message the operator reads
     */
    private function assertAsymmetricAlg(string $jwt, string $what = 'id_token'): void
    {
        $alg = self::jwsAlg($jwt);
        if ($alg === '' || stripos($alg, 'HS') === 0 || strcasecmp($alg, 'none') === 0) {
            throw new \RuntimeException(
                'OIDC: ' . $what . ' must use an asymmetric signature (got ' . ($alg ?: 'none') . ')'
            );
        }
    }

    private function discover(): array
    {
        if ($this->discovery !== null) {
            return $this->discovery;
        }
        $doc = $this->cacheGet('disco_' . $this->issuer, self::DISCO_TTL);
        if ($doc === null) {
            // Discovery 1.0 section 4.1 trims the URL used for retrieval only.
            $doc = $this->httpGetJson(rtrim($this->issuer, '/') . '/.well-known/openid-configuration');
            // issuer in the document is authoritative for later iss comparison.
            if (empty($doc['issuer']) || empty($doc['authorization_endpoint']) || empty($doc['token_endpoint'])) {
                throw new \RuntimeException('OIDC: discovery document is incomplete');
            }
            if (stripos($doc['issuer'], 'https://') !== 0) {
                throw new \RuntimeException('OIDC: discovered issuer is not https');
            }
            if (!$this->assertIssuerMatches($doc)) {
                // Once per fetch, not per login: the cached path below re-checks quietly.
                \OPNsense\SSO\Syslog::write(LOG_WARNING, sprintf(
                    "os-sso oidc: configured issuer '%s' differs from the discovered '%s' only by "
                    . "a trailing slash; set the issuer to exactly '%s'",
                    $this->issuer,
                    (string)$doc['issuer'],
                    (string)$doc['issuer']
                ));
            }
            $this->assertHttpsEndpoints($doc);
            $this->cacheSet('disco_' . $this->issuer, $doc);
        }
        // Re-check on the cached path too: everything downstream (the iss claim
        // comparison) trusts this value, so it must never come back unverified.
        $this->assertIssuerMatches($doc);
        $this->assertHttpsEndpoints($doc);
        return $this->discovery = $doc;
    }

    /** Endpoints out of the discovery document that os-sso will actually use. */
    private const USED_ENDPOINTS = [
        'authorization_endpoint',
        'token_endpoint',
        'userinfo_endpoint',
        'jwks_uri',
        'end_session_endpoint',
        'pushed_authorization_request_endpoint',
    ];

    /**
     * Refuse a discovery document naming an endpoint we would not talk to over TLS.
     *
     * curl() already refuses a plaintext URL on the endpoints the firewall calls itself,
     * so the two that had nothing checking them are the ones the BROWSER is sent to --
     * authorization_endpoint and end_session_endpoint go straight into a redirect. Doing
     * it here instead covers all of them at once, and does it before a ceremony starts
     * rather than halfway through one, which is the difference between an error naming
     * the endpoint and a login that fails somewhere the operator has to go looking.
     */
    private function assertHttpsEndpoints(array $doc): void
    {
        $endpoints = [];
        foreach (self::USED_ENDPOINTS as $key) {
            $endpoints[$key] = $doc[$key] ?? '';
        }
        // RFC 8705 publishes a second token endpoint for the mTLS methods.
        $endpoints['mtls_endpoint_aliases.token_endpoint']
            = $doc['mtls_endpoint_aliases']['token_endpoint'] ?? '';

        foreach ($endpoints as $key => $url) {
            if (is_string($url) && $url !== '' && stripos($url, 'https://') !== 0) {
                throw new \RuntimeException(sprintf(
                    'OIDC: the discovery document publishes a non-https %s',
                    $key
                ));
            }
        }
    }

    /**
     * OIDC Discovery 1.0 section 4.3: the issuer in the document MUST equal the
     * issuer the well-known URL was built from. Without this the operator pins one
     * issuer and the ID token's `iss` is then compared against whatever the document
     * claimed -- so a multi-tenant IdP where a tenant controls its own metadata could
     * hand us a document naming a different issuer, and tokens minted for that other
     * issuer would validate.
     *
     * Exact is the rule, with one tolerance: a difference of a single trailing slash.
     * Older versions stripped it on both sides, and providers that publish one
     * (Authentik's ".../application/o/<slug>/", Auth0) were commonly configured
     * without it; refusing those outright would turn upgrading into a login outage
     * for a mismatch that grants nothing. The token `iss` is still compared strictly
     * against the DISCOVERED issuer, so the tolerance never reaches token validation.
     * Anything else -- case, a doubled slash, another host -- is refused.
     *
     * @return bool true on an exact match, false when only the trailing slash differs
     */
    private function assertIssuerMatches(array $doc): bool
    {
        $discovered = $doc['issuer'] ?? null;
        if ($discovered === $this->issuer) {
            return true;
        }
        if (
            is_string($discovered)
            && $this->issuer !== ''
            && ($discovered === $this->issuer . '/' || $discovered . '/' === $this->issuer)
        ) {
            return false;
        }
        throw new \RuntimeException('OIDC: discovery issuer does not match the configured issuer');
    }

    /**
     * Parsed JWKS keyed by kid, cached on disk with a TTL. $force bypasses the
     * cache (used once on an unknown kid to pick up a key rotation).
     * @return \Firebase\JWT\Key[]
     */
    private function jwks(
        array $disco,
        bool $force,
        string $jwt = '',
        string $algorithmField = 'id_token_signing_alg_values_supported'
    ): array {
        if (empty($disco['jwks_uri'])) {
            throw new \RuntimeException('OIDC: discovery has no jwks_uri');
        }
        $cacheKey = 'jwks_' . $disco['jwks_uri'];
        // A forced refresh (a token naming a kid we do not have) still reuses a copy
        // fetched in the last minute. The back-channel logout endpoint takes any JWT
        // from anyone, so an unknown kid was a free way to make the firewall fetch the
        // IdP's key set on every request; a rotated key is still picked up a minute on.
        $raw = $this->cacheGet($cacheKey, $force ? self::JWKS_MIN_REFRESH : self::JWKS_TTL);
        if ($raw === null) {
            $raw = $this->httpGetJson((string)$disco['jwks_uri']);
            $this->cacheSet($cacheKey, $raw);
        }
        $advertised = $disco[$algorithmField] ?? [];
        return JwkSet::parse($raw, is_array($advertised) ? $advertised : [], $jwt);
    }

    /* ---- small on-disk cache for discovery + JWKS (TTL, www-owned) ----- */

    /**
     * Cache file path inside the vetted state directory. A cache we do not fully
     * control is worse than no cache (a writable JWKS cache is a signature bypass),
     * so StateDir throws rather than hand back a suspect directory.
     */
    private function cacheFile(string $key): string
    {
        return StateDir::path('oidc') . '/' . hash('sha256', $key) . '.json';
    }

    private function cacheGet(string $key, int $ttl): ?array
    {
        try {
            $f = $this->cacheFile($key);
        } catch (\RuntimeException $e) {
            return null; // no usable cache: fall through to a live fetch
        }
        if (!is_file($f) || (time() - (int)@filemtime($f)) > $ttl) {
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
            \OPNsense\SSO\Syslog::write(LOG_WARNING, 'os-sso oidc: cache disabled: ' . $e->getMessage());
            return;
        }
        @file_put_contents($f, json_encode($data), LOCK_EX);
        @chmod($f, 0600);
    }

    private function exchangeCode(array $disco, string $code, string $verifier): array
    {
        $body = [
            'grant_type' => 'authorization_code',
            'code' => $code,
            'redirect_uri' => $this->redirectUri,
        ];
        if ($this->usePkce) {
            if ($verifier === '') {
                throw new \RuntimeException('OIDC: PKCE enabled but no code_verifier in session');
            }
            $body['code_verifier'] = $verifier;
        }
        return $this->tokenRequest($disco, $body, $this->dpop);
    }

    /**
     * POST a grant to the token endpoint, authenticated as this client.
     *
     * Shared by the authorization-code exchange and by the client-credentials grant the
     * Entra group-overage lookup needs -- the client authentication is identical, and
     * having one place for it means a private_key_jwt or mTLS setup works for both
     * without being wired twice.
     */
    private function tokenRequest(array $disco, array $body, ?DPoP $dpop = null): array
    {
        $method = $this->clientAuth->method($disco);
        $endpoint = $this->clientAuth->tokenEndpoint($disco, $method);
        if ($endpoint === '') {
            throw new \RuntimeException('OIDC: discovery has no usable token_endpoint');
        }
        return $this->postToEndpoint($disco, $endpoint, $body, $dpop);
    }

    /**
     * POST a form to one of the IdP's authenticated endpoints, as this client.
     *
     * Shared by the token endpoint and the pushed-authorization one: both are called
     * from the firewall rather than through the browser, and both authenticate the
     * client exactly the same way, so a private_key_jwt or mTLS setup works for both
     * without being wired twice.
     */
    private function postToEndpoint(array $disco, string $endpoint, array $body, ?DPoP $dpop = null): array
    {
        $method = $this->clientAuth->method($disco);
        $nonce = '';
        // A DPoP server may want a nonce of its own first (RFC 9449 section 8): it says so
        // with use_dpop_nonce and a DPoP-Nonce header, and the request is made once more.
        for ($attempt = 1; $attempt <= 2; $attempt++) {
            // Rebuilt each time: a client assertion is single-use (its jti), so a retry
            // carrying the same one would be refused as a replay.
            $form = $body;
            $headers = [
                'Content-Type: application/x-www-form-urlencoded',
                'Accept: application/json',
            ];
            $curlOptions = [];
            $this->clientAuth->apply($disco, $method, $form, $headers, $curlOptions);
            if ($dpop !== null) {
                $headers[] = 'DPoP: ' . $dpop->proof('POST', $endpoint, $nonce);
            }
            [$status, $responseHeaders, $resp] =
                $this->request($endpoint, http_build_query($form), $headers, $curlOptions);
            $json = json_decode($resp, true);
            if (
                $dpop !== null && $attempt === 1 && $nonce === ''
                && is_array($json) && ($json['error'] ?? '') === 'use_dpop_nonce'
                && ($responseHeaders['dpop-nonce'] ?? '') !== ''
            ) {
                $nonce = $responseHeaders['dpop-nonce'];
                continue;
            }
            if (is_array($json) && isset($json['error']) && is_string($json['error'])) {
                throw new OidcErrorResponse('OIDC: ' . $endpoint . ' returned: ' . $json['error'], $json['error']);
            }
            if ($status < 200 || $status >= 300 || !is_array($json)) {
                throw new \RuntimeException('OIDC: ' . $endpoint . ' returned: HTTP ' . $status);
            }
            return $json;
        }
        throw new \RuntimeException('OIDC: ' . $endpoint . ' kept asking for a new DPoP nonce');
    }

    /** The client authentication method in force against this IdP (for diagnostics). */
    private function tokenAuthMethod(array $disco): string
    {
        return $this->clientAuth->method($disco);
    }

    /**
     * Ask the userinfo endpoint for the claims the ID token did not carry.
     *
     * Best-effort enrichment, not a gate -- but a SILENT best effort is how an IdP
     * configured for a signed userinfo response (userinfo_signed_response_alg, a JWT
     * rather than JSON) made groups and email vanish with nothing to read anywhere, and
     * with required groups configured that is a refusal nobody can explain. So a
     * response we cannot use says so, and a signed one is simply verified and used.
     *
     * @return array|null null when there was no usable answer, which is not an empty one
     */
    private function fetchUserInfo(array $disco, string $accessToken, string $tokenType = ''): ?array
    {
        try {
            $resp = $this->userInfoRequest((string)$disco['userinfo_endpoint'], $accessToken, $tokenType);
        } catch (\Throwable $e) {
            \OPNsense\SSO\Syslog::write(LOG_WARNING, 'os-sso oidc: the userinfo request failed: ' . $e->getMessage());
            return null;
        }
        $json = json_decode($resp, true);
        if (is_array($json)) {
            return $json;
        }
        try {
            return $this->decodeSignedUserInfo($disco, trim($resp));
        } catch (\Throwable $e) {
            \OPNsense\SSO\Syslog::write(LOG_WARNING, 'os-sso oidc: unusable userinfo response: ' . $e->getMessage());
            return null;
        }
    }

    /**
     * The userinfo request, presenting the token the way it was issued.
     *
     * A DPoP-bound token (token_type DPoP) goes as `Authorization: DPoP` with a fresh proof
     * naming this request and the token (ath); a resource server may ask for its own nonce
     * once, like the token endpoint. Anything else goes as a bearer token -- including when
     * DPoP was asked for and the IdP issued a plain bearer token anyway.
     */
    private function userInfoRequest(string $endpoint, string $accessToken, string $tokenType): string
    {
        $accept = 'Accept: application/json, application/jwt';
        if ($this->dpop === null || strcasecmp($tokenType, 'DPoP') !== 0) {
            return $this->httpGet($endpoint, ['Authorization: Bearer ' . $accessToken, $accept]);
        }
        $nonce = '';
        for ($attempt = 1; $attempt <= 2; $attempt++) {
            [$status, $headers, $body] = $this->request($endpoint, null, [
                'Authorization: DPoP ' . $accessToken,
                'DPoP: ' . $this->dpop->proof('GET', $endpoint, $nonce, $accessToken),
                $accept,
            ]);
            if (
                $status === 401 && $attempt === 1 && ($headers['dpop-nonce'] ?? '') !== ''
                && stripos($headers['www-authenticate'] ?? '', 'use_dpop_nonce') !== false
            ) {
                $nonce = $headers['dpop-nonce'];
                continue;
            }
            if ($status < 200 || $status >= 300) {
                throw new \RuntimeException('OIDC: HTTP ' . $status . ' from ' . $endpoint);
            }
            return $body;
        }
        throw new \RuntimeException('OIDC: ' . $endpoint . ' kept asking for a new DPoP nonce');
    }

    /**
     * A signed userinfo response (OIDC Core section 5.3.2): a JWT, not a JSON object.
     *
     * Verified exactly like an ID token -- same key set, same refusal of a symmetric or
     * absent algorithm -- because it is about to override authorization claims. `iss` and
     * `aud` are optional on this one per the spec, so they are checked when present rather
     * than required; the `sub` equality the caller enforces is what actually binds the
     * response to the token that asked for it.
     *
     * An encrypted response (JWE, five segments) lands here too and is refused by the
     * segment count, which is the intended answer: os-sso holds no decryption key.
     */
    private function decodeSignedUserInfo(array $disco, string $jwt): array
    {
        if ($jwt === '' || substr_count($jwt, '.') !== 2) {
            throw new \RuntimeException('the response is neither JSON nor a signed JWT');
        }
        $this->assertAsymmetricAlg($jwt, 'userinfo response');
        TokenType::refuse($jwt, self::NOT_ID_TOKENS, 'signed userinfo');
        try {
            $claims = JWT::decode($jwt, $this->jwks($disco, false, $jwt, 'userinfo_signing_alg_values_supported'));
        } catch (\UnexpectedValueException $e) {
            if (stripos($e->getMessage(), 'kid') === false) {
                throw $e;
            }
            $claims = JWT::decode($jwt, $this->jwks($disco, true, $jwt, 'userinfo_signing_alg_values_supported'));
        }
        if (isset($claims->iss) && $claims->iss !== $disco['issuer']) {
            throw new \RuntimeException('signed userinfo: issuer mismatch');
        }
        if (isset($claims->aud) && !in_array($this->clientId, (array)$claims->aud, true)) {
            throw new \RuntimeException('signed userinfo: audience does not contain client_id');
        }
        return (array)$claims;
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

    /* ---- HTTP helpers: TLS verification always on, bounded, short ------ */

    private function httpGetJson(string $url): array
    {
        $json = json_decode($this->httpGet($url, ['Accept: application/json']), true);
        if (!is_array($json)) {
            throw new \RuntimeException('OIDC: expected JSON from ' . $url);
        }
        return $json;
    }

    private function httpGet(string $url, array $headers = []): string
    {
        return $this->curl($url, null, $headers);
    }

    /**
     * @param array $extraOptions curl options from the client authentication (the mTLS
     *                            certificate pair), applied after ours
     */
    private function curl(string $url, ?string $postBody, array $headers, array $extraOptions = []): string
    {
        [$httpCode, , $resp] = $this->request($url, $postBody, $headers, $extraOptions);
        if ($httpCode < 200 || $httpCode >= 300) {
            throw new \RuntimeException('OIDC: HTTP ' . $httpCode . ' from ' . $url);
        }
        return $resp;
    }

    /**
     * One HTTP request, answered whatever its status: [status, headers, body], header
     * names lowercased. For the callers that read an error response (a DPoP nonce comes
     * with a 400 or a 401); everything else goes through curl(), which refuses non-2xx.
     *
     * @return array{0:int,1:array<string,string>,2:string}
     */
    private function request(string $url, ?string $postBody, array $headers, array $extraOptions = []): array
    {
        if (stripos($url, 'https://') !== 0) {
            throw new \RuntimeException('OIDC: refusing non-https endpoint ' . $url);
        }
        if (self::$transport !== null) {
            return (self::$transport)($url, $postBody, $headers);
        }
        $timeout = $this->requestTimeout();
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT_MS => $timeout,
            CURLOPT_TIMEOUT_MS => $timeout,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_BUFFERSIZE => 16384,
            CURLOPT_NOPROGRESS => false,
            CURLOPT_PROGRESSFUNCTION => function ($ch, $dlTotal, $dlNow) {
                return ($dlNow > self::MAX_BODY) ? 1 : 0; // abort oversized responses
            },
        ]);
        if ($postBody !== null) {
            curl_setopt($ch, CURLOPT_POST, true);
            curl_setopt($ch, CURLOPT_POSTFIELDS, $postBody);
        }
        if (!empty($extraOptions)) {
            curl_setopt_array($ch, $extraOptions);
        }
        $responseHeaders = [];
        curl_setopt($ch, CURLOPT_HEADERFUNCTION, function ($ch, string $line) use (&$responseHeaders): int {
            $parts = explode(':', $line, 2);
            if (count($parts) === 2) {
                $responseHeaders[strtolower(trim($parts[0]))] = trim($parts[1]);
            }
            return strlen($line);
        });
        $resp = curl_exec($ch);
        $err = curl_error($ch);
        $httpCode = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);

        if ($resp === false) {
            throw new \RuntimeException('OIDC: HTTP request failed: ' . $err);
        }
        return [$httpCode, $responseHeaders, (string)$resp];
    }

    /**
     * Give every request this instance still makes this many seconds between them, on
     * top of the limit each one has: for a caller that somebody is waiting behind.
     */
    public function limitTotalTime(int $seconds): void
    {
        $this->deadline = microtime(true) + $seconds;
    }

    /** Milliseconds the next request may take. */
    private function requestTimeout(): int
    {
        $limit = self::HTTP_TIMEOUT * 1000;
        if ($this->deadline === null) {
            return $limit;
        }
        $left = (int)(($this->deadline - microtime(true)) * 1000);
        if ($left <= 0) {
            throw new \RuntimeException('OIDC: the IdP took too long to answer');
        }
        return min($limit, $left);
    }

    private function randomToken(int $bytes = 32): string
    {
        return rtrim(strtr(base64_encode(random_bytes($bytes)), '+/', '-_'), '=');
    }
}
