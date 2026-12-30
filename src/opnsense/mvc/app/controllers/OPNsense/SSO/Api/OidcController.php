<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO\Api;

use OPNsense\Auth\AuthenticationFactory;
use OPNsense\Base\ApiControllerBase;
use OPNsense\SSO\AuditLog;
use OPNsense\SSO\NormalizedIdentity;
use OPNsense\SSO\AccessPolicy;
use OPNsense\SSO\IdentityMapper;
use OPNsense\SSO\StepUp;
use OPNsense\SSO\SessionEstablisher;
use OPNsense\SSO\SignedInLogin;
use OPNsense\SSO\SessionRegistry;
use OPNsense\SSO\VpnAuthorizer;
use OPNsense\SSO\CaptivePortalAuthorizer;
use OPNsense\SSO\ClientAuth;
use OPNsense\SSO\FaviconProxy;
use OPNsense\SSO\HtmlPage;
use OPNsense\SSO\LogoutGuard;
use OPNsense\SSO\NavigationGuard;
use OPNsense\SSO\RateLimited;
use OPNsense\SSO\RateLimiter;
use OPNsense\SSO\RequestObjectStore;
use OPNsense\SSO\ReturnUrl;
use OPNsense\SSO\ServiceScope;
use OPNsense\SSO\SiteUrl;
use OPNsense\SSO\VpnLoginGuard;
use OPNsense\SSO\Protocol\OidcProtocol;

/**
 * OIDC browser flow endpoints. Pre-auth: doAuth() returns true so the IdP can
 * reach login/callback without an existing session. Security here
 * rests on the in-session anti-replay material (state/nonce/PKCE), not on the
 * usual CSRF token.
 */
class OidcController extends ApiControllerBase
{
    /**
     * The identity the IdP vouched for, once verified: a login refused after that point
     * logs who it was, so an operator can link the account by hand (SSO Account Links).
     */
    private ?NormalizedIdentity $verified = null;

    public function doAuth()
    {
        return true;
    }

    /**
     * Pre-auth AND CSRF-exempt, like the SAML controller. With response_mode=form_post
     * the IdP delivers the callback as a cross-site HTTP-POST that cannot carry the
     * WebGUI CSRF token; the base gate would 403 it. What protects this flow is not a
     * CSRF token but the single-use state/nonce/PKCE material minted at login.
     */
    public function beforeExecuteRoute($dispatcher)
    {
        return true;
    }

    /** GET /api/sso/oidc/login?provider=<name> */
    public function loginAction()
    {
        // A step-up is a login by someone already signed in, on purpose (StepUp).
        $stepUp = (string)($this->request->get('stepup') ?? '') === '1';
        $signedIn = (string)($this->session->get('Username') ?? '');
        if ($signedIn !== '' && !$stepUp) {
            // A WebGUI login link opened by someone already signed in lands where the
            // login would have; VPN, portal and non-navigation requests are refused.
            $to = SignedInLogin::landing(
                (string)($this->request->get('vpn') ?? ''),
                (string)($this->request->get('cp') ?? ''),
                (string)($this->request->get('url') ?? ''),
                fn() => (string)($this->authServer($this->request->get('provider'))->ssoLoginRedirect ?? '')
            );
            if ($to !== null) {
                $this->response->redirect($to, true);
                return gettext('Already logged in.');
            }
            $this->response->setStatusCode(400, 'Bad Request');
            return gettext('Already logged in.');
        }
        // OPNsense\Mvc\Session snapshots then aborts the native session, so raw
        // $_SESSION writes are dropped. Reopen the native session ourselves so the
        // protocol's anti-replay state (state/nonce/PKCE verifier) actually persists.
        $this->startSession();
        try {
            // Pre-auth endpoint: cap how often one source can start a ceremony (each
            // one costs a discovery/JWKS lookup and a session write). Counted per
            // source, and a source is frequently a whole NATed office arriving at nine
            // in the morning -- so the ceiling is a floor under abuse, not an estimate
            // of how many people are behind one address.
            NavigationGuard::assertNavigation();
            RateLimiter::hit('oidc-login', $this->clientIp(), 60);
            $provider = $this->request->get('provider');
            $auth = $this->authServer($provider);

            // OpenVPN deferred web-auth: the one-time VPN session id, and Captive
            // Portal deferred login: the zone id + the client's original destination.
            // Both ride through the OIDC ceremony so the callback can authorize the
            // tunnel / captive client instead of opening a WebGUI session.
            $vpn = preg_replace('/[^a-f0-9]/', '', (string)$this->request->get('vpn'));
            $cp = preg_replace('/[^0-9]/', '', (string)$this->request->get('cp'));
            // Which of the three doors this login is for, and whether this provider was
            // offered for it. Checked here so a ceremony that could not be honoured is
            // never started, and again at the callback, which is where it binds.
            ServiceScope::assert((array)$auth->ssoServices, self::serviceFor($vpn, $cp), (string)$provider);
            if ($stepUp) {
                StepUp::assertAllowed($auth, $vpn, $cp);
            }
            if ($vpn !== '' && !VpnLoginGuard::confirmed($vpn)) {
                $page = VpnLoginGuard::page(
                    $vpn,
                    '/api/sso/oidc/login?' . http_build_query(['provider' => (string)$provider, 'vpn' => $vpn]),
                    $this->clientIp()
                );
                session_write_close();
                $this->html();
                return $page;
            }

            $protocol = $this->protocolFor($provider, $auth, $stepUp);
            $returnUrl = (string)($this->request->get('url') ?? '/');
            // Set by the e-mail box of the sign-in page (DiscoveryController); a plain
            // address only, anything else is dropped rather than sent to the IdP.
            $url = $protocol->startLogin($returnUrl, (string)($this->request->get('login_hint') ?? ''));

            // Validated here, at the door: the portal page filters it too, but a
            // crafted login link never goes through the portal page.
            $cpurl = $cp !== ''
                ? CaptivePortalAuthorizer::sanitizeRedirect((string)($this->request->get('cpurl') ?? ''))
                : '';

            // Record this in-flight login keyed by its OIDC state. Keying by state
            // (not a single shared session key) means two concurrent logins to
            // different providers in one browser no longer clobber each other's
            // provider / vpn / cp -- the callback recovers the right one by the
            // state it gets back. The per-provider state/nonce/verifier the protocol
            // stores are already namespaced; this closes the last shared keys.
            $this->recordFlow($protocol->getLastState(), [
                'provider' => (string)$provider,
                'vpn' => $vpn,
                'cp' => $cp,
                'cpurl' => $cpurl,
                'stepup' => $stepUp ? $signedIn ?: '*' : '',
            ]);
        } catch (\Throwable $e) {
            return $this->fail($e);
        }
        session_write_close();
        $this->response->redirect($url, true);
        return gettext('Redirecting to identity provider...');
    }

    /** GET|POST /api/sso/oidc/callback (POST with response_mode=form_post) */
    public function callbackAction()
    {
        // Only a step-up comes back to a browser that is signed in; checked once its
        // flow is known, below.
        $signedIn = $this->session->get('Username') !== null;
        $this->startSession();
        // form_post delivers the same parameters in the body instead of the query.
        $response = ($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST' && !empty($_POST) ? $_POST : $_GET;
        try {
            RateLimiter::hit('oidc-callback', $this->clientIp(), 60);
            // Recover this login's in-flight record by the state the IdP echoes back
            // (single use). Trust the provider recorded at startLogin over any query
            // param, so a crafted callback URL cannot steer which provider validates.
            // With JARM the state sits inside the signed response: read it unverified,
            // only to find the flow -- the protocol verifies the JWT, then the state.
            $state = (string)($response['state'] ?? OidcProtocol::peekJarmState((string)($response['response'] ?? '')));
            $flow = $this->consumeFlow($state);
            if (!is_array($flow) || (string)($flow['provider'] ?? '') === '') {
                // The redirect_uri names no provider, so there is nothing else to go on.
                throw new \RuntimeException(
                    'OIDC: unknown or expired login (older than 10 minutes, or started in another browser)'
                );
            }
            // The account that started a step-up, '*' when nobody was signed in then.
            $stepUp = (string)($flow['stepup'] ?? '');
            if ($signedIn && $stepUp === '') {
                session_write_close();
                $this->response->setStatusCode(400, 'Bad Request');
                return gettext('Already logged in.');
            }
            $provider = (string)$flow['provider'];
            $auth = $this->authServer($provider);
            $protocol = $this->protocolFor($provider, $auth, $stepUp !== '');

            $identity = $protocol->handleCallback($response);
            $this->verified = $identity;
            $identity->authServer = (string)$provider;

            $cp = (string)($flow['cp'] ?? '');
            $cpurl = (string)($flow['cpurl'] ?? '');
            $vpn = (string)($flow['vpn'] ?? '');
            // The door this login is about to open has to be one this provider was
            // offered for. Asserted again here, not only at /login: this is the request
            // that authorizes something.
            ServiceScope::assert((array)$auth->ssoServices, self::serviceFor($vpn, $cp), (string)$provider);
            if ($stepUp !== '') {
                StepUp::assertAllowed($auth, $vpn, $cp);
            }

            // Provider-level door policy, before ANY path below (captive portal, VPN
            // or WebGUI) and before any local account is touched or created.
            AccessPolicy::assert((array)$auth->ssoRequiredGroups, $identity, (bool)$auth->ssoDeprovision);
            RateLimiter::completed(['oidc-login', 'oidc-callback'], $this->clientIp(), $provider . '|' . $identity->subject);

            // Captive Portal path: authorize the captive client's IP in its zone. No
            // WebGUI session, and no local account required -- evaluated from the
            // verified identity and the zone's group policy before any mapping, though
            // an account that IS there must not be disabled.
            if ($cp !== '') {
                $cpRes = CaptivePortalAuthorizer::authorize(
                    $cp,
                    (string)$provider,
                    $identity,
                    (string)($_SERVER['REMOTE_ADDR'] ?? ''),
                    CaptivePortalAuthorizer::timeoutFor($auth, $identity)
                );
                // Record what was granted, so a back-channel logout, a SCIM
                // deactivation or an administrator can take it back -- and give the
                // access back up if that record cannot be written.
                CaptivePortalAuthorizer::recordGrant($cpRes, [
                    'provider' => (string)$provider,
                    'issuer' => $protocol->getIssuer(),
                    'sub' => $identity->subject,
                    'sid' => $protocol->getLastSessionId(),
                    'lifetime' => (int)$auth->ssoSessionLifetime,
                ] + $this->revalidation($auth, $protocol, (string)$provider));
                session_write_close();
                // This page bounces off-site; our own URL holds the code and state.
                $this->html("'self'", false, ['Referrer-Policy' => 'no-referrer']);
                return CaptivePortalAuthorizer::donePage($cpRes['username'], $cpurl);
            }

            $now = time();
            $startedBy = $stepUp === '*' ? '' : $stepUp;
            $mapper = new IdentityMapper(
                StepUp::mapper($auth, $stepUp !== '', $now, $startedBy),
                strictBinding: (bool)$auth->ssoStrictBinding
            );
            $username = $mapper->resolve(
                $identity,
                (bool)$auth->ssoCreateUsers,
                (array)$auth->ssoDefaultGroups
            );

            // OpenVPN deferred web-auth path: authorize the tunnel, do NOT open a
            // WebGUI admin session (different security context).
            if ($vpn !== '') {
                VpnAuthorizer::grant($vpn, $username, (string)($_SERVER['REMOTE_ADDR'] ?? ''), (string)$provider, [
                    'issuer' => $protocol->getIssuer(),
                    'sub' => $identity->subject,
                    'sid' => $protocol->getLastSessionId(),
                    'lifetime' => (int)$auth->ssoSessionLifetime,
                ] + $this->revalidation($auth, $protocol, (string)$provider));
                session_write_close();
                $this->html();
                return VpnAuthorizer::donePage($username);
            }

            if ($stepUp !== '') {
                StepUp::assertSameAccount($startedBy, $username);
            }
            (new SessionEstablisher())->establish($username, (string)$provider, [
                'issuer' => $protocol->getIssuer(),
                'sub' => $identity->subject,
                'sid' => $protocol->getLastSessionId(),
                'lifetime' => (int)$auth->ssoSessionLifetime,
            ] + $this->revalidation($auth, $protocol, (string)$provider));
            // Keep what RP-initiated logout (SLO) needs, in the fresh session.
            $_SESSION['sso_logout'] = [
                'type' => 'oidc',
                'provider' => (string)$provider,
                'id_token' => $protocol->getLastIdToken(),
            ];
            if ($stepUp !== '') {
                StepUp::audit($username, (string)$provider, StepUp::until($auth, $now));
            }
            $returnUrl = $this->landing($protocol->consumeReturnUrl(), $auth);
        } catch (\Throwable $e) {
            return $this->fail($e);
        }
        session_write_close();
        $this->response->redirect($returnUrl, true);
        return gettext('Login successful, redirecting...');
    }

    /** GET /api/sso/oidc/icon?provider=<name> -- proxied IdP favicon. */
    public function iconAction()
    {
        try {
            // Pre-auth, and on a cache miss it reaches out to the IdP (DNS plus up to
            // two HTTPS fetches). Generous, because one login page pulls one icon per
            // configured provider; a failed hit just renders as a missing icon.
            RateLimiter::hit('sso-icon', $this->clientIp(), 60);
            $auth = $this->authServer($this->request->get('provider'));
            $icon = FaviconProxy::fetch((string)$auth->ssoIssuer);
        } catch (\Throwable $e) {
            $this->response->setStatusCode(404, 'Not Found');
            return '';
        }
        foreach (FaviconProxy::headers($icon['type']) as $header => $value) {
            $this->response->setHeader($header, $value);
        }
        return $icon['data'];
    }

    /**
     * GET /api/sso/oidc/jwks?provider=<name> -- the public half of our client key.
     *
     * Only meaningful with private_key_jwt. Point the IdP's JWKS URL here and a key
     * rollover on this side needs no copy-paste over there. Public parameters only:
     * ClientAuth::publicJwks() reads n/e (or crv/x/y) out of the key and has no path
     * that can emit the private exponent.
     */
    public function jwksAction()
    {
        try {
            RateLimiter::hit('oidc-jwks', $this->clientIp(), 60);
            $auth = $this->authServer($this->request->get('provider'));
            $jwks = ClientAuth::publicJwks(
                (string)$auth->ssoPrivateKey,
                (string)$auth->ssoAssertionAlg,
                (string)$auth->ssoPrivateKeyId
            );
        } catch (\Throwable $e) {
            // A provider with no client key simply has no JWKS to publish.
            if (!$e instanceof RateLimited) {
                \OPNsense\SSO\Syslog::write(LOG_NOTICE, 'os-sso oidc jwks: ' . $e->getMessage());
            }
            $this->response->setStatusCode(404, 'Not Found');
            return '';
        }
        $this->response->setContentType('application/json', 'UTF-8');
        $this->response->setHeader('Cache-Control', 'public, max-age=3600');
        return json_encode($jwks, JSON_UNESCAPED_SLASHES);
    }

    /**
     * GET /api/sso/oidc/request?id=<id> -- a signed request object, fetched by the IdP
     * when the authorization request names it by reference (JAR request_uri, RFC 9101
     * section 5.2). Served as long as it is valid (RequestObjectStore::TTL), not once:
     * it is the same signed object a by-value request puts in the browser URL.
     */
    public function requestAction()
    {
        $this->response->setHeader('Cache-Control', 'no-store');
        try {
            RateLimiter::hit('oidc-request', $this->clientIp(), 120);
            $jwt = RequestObjectStore::get((string)$this->request->get('id'));
        } catch (\Throwable $e) {
            if (!$e instanceof RateLimited) {
                \OPNsense\SSO\Syslog::write(LOG_NOTICE, 'os-sso oidc request object: ' . $e->getMessage());
            }
            $jwt = null;
        }
        if ($jwt === null) {
            $this->response->setStatusCode(404, 'Not Found');
            return '';
        }
        $this->response->setContentType('application/oauth-authz-req+jwt');
        return $jwt;
    }

    /**
     * POST /api/sso/oidc/backchannel?provider=<name> -- OIDC Back-Channel Logout.
     *
     * The IdP calls this server-to-server when a session ends on its side, so that a
     * user disabled (or logged out) there does not keep an open WebGUI session here
     * until it idles out. No browser, no cookie: the signed logout_token is the whole
     * of the authentication, and it is validated in full before anything is ended.
     */
    public function backchannelAction()
    {
        // Section 2.8: never cache, and answer 200 with no body on success.
        $this->response->setHeader('Cache-Control', 'no-store');
        try {
            // Higher ceiling: one IdP legitimately logs out many sessions at once.
            RateLimiter::hit('oidc-backchannel', $this->clientIp(), 120);
            $provider = $this->request->get('provider');
            $auth = $this->authServer($provider);
            $protocol = $this->protocolFor($provider, $auth);
            $token = (string)($_POST['logout_token'] ?? '');
            if ($token === '') {
                throw new \RuntimeException('no logout_token in the request');
            }
            $subject = $protocol->validateLogoutToken($token);
            $ended = SessionRegistry::destroyForSubject(
                $protocol->getIssuer(),
                $subject['sub'],
                $subject['sid']
            );
            \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf(
                'os-sso oidc: back-channel logout from %s ended %d session(s)',
                (string)$provider,
                $ended
            ));
        } catch (\Throwable $e) {
            if (!$e instanceof RateLimited) {
                \OPNsense\SSO\Syslog::write(LOG_ERR, 'os-sso oidc backchannel: ' . $e->getMessage());
            }
            $this->response->setStatusCode(400, 'Bad Request');
            return '';
        }
        $this->response->setStatusCode(200, 'OK');
        return '';
    }

    /**
     * GET /api/sso/oidc/frontchannel?provider=<name>&iss=...&sid=... -- OIDC Front-Channel
     * Logout.
     *
     * The IdP loads this in an iframe when a session ends on its side, and ends ours for
     * the same IdP session. It is the logout Entra ID offers (it has no back-channel), so
     * without it a sign-out at Entra left the WebGUI session open until it idled out.
     * The page must be frameable by the IdP, and by the IdP only.
     */
    public function frontchannelAction()
    {
        $this->response->setHeader('Cache-Control', 'no-store');
        $this->response->setHeader('Content-Type', 'text/html; charset=UTF-8');
        $this->response->setHeader('X-Content-Type-Options', 'nosniff');
        try {
            RateLimiter::hit('oidc-frontchannel', $this->clientIp(), 120);
            $provider = $this->request->get('provider');
            $auth = $this->authServer($provider);
            $protocol = $this->protocolFor($provider, $auth);
            $this->response->setHeader(
                'Content-Security-Policy',
                "default-src 'none'; frame-ancestors " . (implode(' ', $protocol->frontChannelOrigins()) ?: "'none'")
            );
            $sid = $protocol->frontChannelSid($_GET);
            $ended = SessionRegistry::destroyForSubject($protocol->getIssuer(), '', $sid);
            \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf(
                'os-sso oidc: front-channel logout from %s ended %d session(s)',
                (string)$provider,
                $ended
            ));
        } catch (\Throwable $e) {
            if (!$e instanceof RateLimited) {
                \OPNsense\SSO\Syslog::write(LOG_ERR, 'os-sso oidc frontchannel: ' . $e->getMessage());
            }
            $this->response->setStatusCode(400, 'Bad Request');
            return '';
        }
        $this->response->setStatusCode(200, 'OK');
        return '<!doctype html><html><head><meta charset="utf-8"><title>Signed out</title></head><body></body></html>';
    }

    /** GET /api/sso/oidc/logout -- RP-initiated Single Logout. */
    public function logoutAction()
    {
        $this->startSession();
        // A third-party page must not be able to end the session for the user.
        if (!LogoutGuard::allow()) {
            $page = LogoutGuard::confirm('/api/sso/logout');
            session_write_close();
            $this->html();
            return $page;
        }
        $logout = $_SESSION['sso_logout'] ?? null;

        $url = '';
        try {
            if (is_array($logout) && ($logout['type'] ?? '') === 'oidc' && !empty($logout['provider'])) {
                $auth = $this->authServer($logout['provider']);
                $protocol = $this->protocolFor($logout['provider'], $auth);
                // Back through our own page, not straight to '/': see loggedoutAction().
                $url = $protocol->buildLogoutUrl(
                    (string)($logout['id_token'] ?? ''),
                    $this->baseUrlFor($auth) . OidcProtocol::POST_LOGOUT_PATH
                );
            }
        } catch (\Throwable $e) {
            \OPNsense\SSO\Syslog::write(LOG_ERR, 'os-sso oidc logout: ' . $e->getMessage());
        }

        SessionEstablisher::destroyCurrent();
        $this->response->redirect($url !== '' ? $url : '/', true);
        return gettext('Logging out...');
    }

    /**
     * GET /api/sso/oidc/loggedout -- where the IdP sends the browser after logout.
     *
     * Only a stepping stone to the login page: the IdP's redirect carries the IdP as
     * Referer, which core's HTTP_REFERER check refuses on a session-less request
     * (issue #10). This page touches no session and starts none.
     */
    public function loggedoutAction()
    {
        $this->html('', false, ['Referrer-Policy' => 'no-referrer']);
        return HtmlPage::signedOut('/');
    }

    /* ------------------------------------------------------------------ */

    /** How long an unfinished login stays recoverable, and how many may pile up. */
    private const FLOW_TTL = 600;
    private const FLOW_MAX = 5;

    /**
     * Remember an in-flight login, keyed by its OIDC state.
     *
     * Bounded on purpose: /login is pre-auth, so anyone holding a session cookie can
     * start arbitrarily many ceremonies and each used to leave a record behind for
     * good. Expired entries go on every write and only the newest FLOW_MAX survive,
     * which is well past any real "several tabs at once" case.
     */
    private function recordFlow(string $state, array $flow): void
    {
        $flows = is_array($_SESSION['sso_oidc_flows'] ?? null) ? $_SESSION['sso_oidc_flows'] : [];
        $now = time();
        foreach ($flows as $key => $known) {
            if (!is_array($known) || ($now - (int)($known['ts'] ?? 0)) > self::FLOW_TTL) {
                unset($flows[$key]);
            }
        }
        $flow['ts'] = $now;
        $flows[$state] = $flow;
        if (count($flows) > self::FLOW_MAX) {
            $flows = array_slice($flows, -self::FLOW_MAX, null, true);
        }
        $_SESSION['sso_oidc_flows'] = $flows;
    }

    /** Single-use lookup of an in-flight login; null when unknown or expired. */
    private function consumeFlow(string $state): ?array
    {
        $flow = $_SESSION['sso_oidc_flows'][$state] ?? null;
        if (!is_array($flow)) {
            return null;
        }
        unset($_SESSION['sso_oidc_flows'][$state]);
        return (time() - (int)($flow['ts'] ?? 0)) > self::FLOW_TTL ? null : $flow;
    }

    /**
     * What the session record needs for the sweeper to revalidate it with the IdP:
     * nothing unless the provider asks for it, so no refresh token sits on disk for one
     * that does not.
     */
    private function revalidation($auth, OidcProtocol $protocol, string $provider): array
    {
        if ((int)($auth->ssoRevalidateMinutes ?? 0) <= 0) {
            return [];
        }
        $token = $protocol->getLastRefreshToken();
        if ($token === '') {
            \OPNsense\SSO\Syslog::write(LOG_WARNING, sprintf(
                "os-sso: '%s' revalidates its sessions but the IdP issued no refresh token "
                    . '(offline_access scope?): this session will not be revalidated',
                $provider
            ));
            return [];
        }
        return ['refresh_token' => $token, 'dpop_key' => $protocol->getLastDpopKey()];
    }

    private function protocolFor($provider, $auth = null, bool $stepUp = false): OidcProtocol
    {
        $auth = $auth ?? $this->authServer($provider);
        return OidcProtocol::forServer(
            (string)$provider,
            $auth,
            $this->baseUrlFor($auth),
            $stepUp ? StepUp::protocolOverrides($auth) : []
        );
    }

    /** Post-login landing path: requested page, else the configured default (ReturnUrl). */
    private function landing(string $returnUrl, $auth): string
    {
        return ReturnUrl::landing($returnUrl, (string)($auth->ssoLoginRedirect ?? ''));
    }

    /** Configured Base URL override for this provider, else a vetted auto-detect. */
    private function baseUrlFor($auth): string
    {
        return SiteUrl::forProvider($auth);
    }

    private function authServer($provider)
    {
        if (empty($provider)) {
            throw new \RuntimeException('missing provider');
        }
        $auth = (new AuthenticationFactory())->get($provider);
        if ($auth === null || $auth->getType() !== 'oidc') {
            throw new \RuntimeException('unknown OIDC provider');
        }
        return $auth;
    }

    /** Reopen the native PHP session (the Mvc wrapper aborts it at dispatch). */
    /** Direct TCP peer -- never a forwardable header. */
    private function clientIp(): string
    {
        return (string)($_SERVER['REMOTE_ADDR'] ?? '');
    }

    /** Which door a flow is for, from the two parameters that mark the other two. */
    private static function serviceFor(string $vpn, string $cp): string
    {
        if ($cp !== '') {
            return ServiceScope::PORTAL;
        }
        return $vpn !== '' ? ServiceScope::VPN : ServiceScope::WEBGUI;
    }

    /**
     * Send the headers for one of our own HTML pages: content type, no framing, no
     * loading anything.
     *
     * @param array<string,string> $extra headers to add on top
     */
    private function html(string $formAction = "'self'", bool $inlineScript = false, array $extra = []): void
    {
        foreach (HtmlPage::headers($formAction, $inlineScript) + $extra as $header => $value) {
            $this->response->setHeader($header, $value);
        }
    }

    private function startSession(): void
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            session_start();
        }
    }


    private function fail(\Throwable $e): string
    {
        if ($e instanceof RateLimited) {
            $this->response->setStatusCode(429, 'Too Many Requests');
            $this->response->setHeader('Retry-After', '60');
            return gettext('SSO login failed. See the firewall system log for details.');
        }
        // Detail goes to the log only; the unauthenticated caller gets a generic
        // message (avoid reflecting internal error text).
        \OPNsense\SSO\Syslog::write(LOG_ERR, 'os-sso oidc: ' . $e->getMessage());
        AuditLog::event('login_failure', [
            'protocol' => 'oidc',
            'provider' => (string)($this->request->get('provider') ?? ''),
            'ip' => $this->clientIp(),
            'user' => $this->verified?->username,
            'subject' => $this->verified?->subject,
            'reason' => $e->getMessage(),
        ], LOG_WARNING);
        $this->response->setStatusCode(400, 'Bad Request');
        return gettext('SSO login failed. See the firewall system log for details.');
    }
}
