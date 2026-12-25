<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO\Api;

use OPNsense\Auth\AuthenticationFactory;
use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Config;
use OPNsense\SSO\SamlMetadata;
use OPNsense\SSO\ApiTokenExchange;
use OPNsense\SSO\AuditLog;
use OPNsense\SSO\AuditSummary;
use OPNsense\SSO\CredentialExpiry;
use OPNsense\SSO\Elevation;
use OPNsense\SSO\HomeRealm;
use OPNsense\SSO\IdpHealth;
use OPNsense\SSO\SessionRegistry;
use OPNsense\SSO\LocalAccountWriter;
use OPNsense\SSO\SiteUrl;
use OPNsense\SSO\StateDir;
use OPNsense\SSO\Protocol\OidcProtocol;

/**
 * Diagnostics behind the WebGUI ACL (no doAuth override here: this one is
 * for administrators, unlike the pre-auth login endpoints).
 *
 * Debugging an SSO setup otherwise means reading syslog and guessing. This answers the
 * questions that actually come up: does the IdP resolve, is the certificate the one I
 * think, which URLs do I have to register there, who is logged in right now -- and it
 * lets an operator drop the discovery/JWKS/metadata caches after changing something at
 * the IdP instead of waiting out a TTL.
 *
 * It changes no configuration, but it is not read-only: it ends sessions and drops
 * caches, so both name who did it.
 */
class DiagnosticsController extends ApiControllerBase
{
    private const MAX_HTTP_BODY = 1048576;

    /** GET /api/sso/diagnostics/providers -- configured providers and their URLs. */
    public function providersAction()
    {
        $out = [];
        $unbounded = [];
        $health = IdpHealth::status();
        foreach ($this->ssoServers() as $server) {
            $name = (string)$server->name;
            $type = (string)$server->type;
            $auth = (new AuthenticationFactory())->get($name);
            if ($auth === null) {
                continue;
            }
            if ($type === 'jwt' && ApiTokenExchange::unbounded($auth)) {
                $unbounded[] = $name;
            }
            $base = SiteUrl::forProvider($auth);
            $row = [
                'name' => $name,
                'type' => $type,
                'base_url' => $base,
                'base_url_configured' => trim((string)($auth->ssoBaseUrl ?? '')) !== '',
                'create_users' => !empty($auth->ssoCreateUsers),
                'group_sync' => !empty($auth->ssoGroupSync),
                'deprovision' => !empty($auth->ssoDeprovision),
                'required_groups' => implode(', ', (array)$auth->ssoRequiredGroups),
                'default_groups' => implode(', ', (array)$auth->ssoDefaultGroups),
                'session_lifetime' => (int)($auth->ssoSessionLifetime ?? 0),
                'inactive_days' => (int)trim((string)($server->sso_inactive_days ?? '')),
                'email_domains' => implode(', ', HomeRealm::parseDomains((string)($server->sso_email_domains ?? ''))),
                'scim' => !empty($auth->ssoScimEnabled),
                'urls' => $this->urlsFor($type, $base, $name, !empty($auth->ssoScimEnabled)),
                // Dated certificates and secrets, soonest first.
                'credentials' => $this->credentialRows(CredentialExpiry::forServer($server, time())),
                'health' => $health[$name] ?? null,
            ];
            $out[] = $row;
        }
        // Accounts sharing a uid share their groups and os-sso's records; logins and SCIM
        // refuse them until an operator separates them (GHSA-wvvw-f723-h7ph).
        $shared = [];
        foreach ((new LocalAccountWriter())->sharedUids() as $uid => $names) {
            $shared[] = ['uid' => (string)$uid, 'accounts' => $names];
        }
        // A domain several providers list on the same door: the e-mail box sends it to
        // one of them only.
        $overlaps = [];
        foreach (HomeRealm::overlaps() as $domain => $names) {
            $overlaps[] = ['domain' => $domain, 'providers' => $names];
        }
        return [
            'providers' => $out,
            'shared_uids' => $shared,
            'domain_overlaps' => $overlaps,
            'standing_elevated' => Elevation::standing(),
            'unbounded_exchanges' => $unbounded,
        ];
    }

    /**
     * GET /api/sso/diagnostics/check/$provider -- talk to the IdP and report.
     * Everything here is a live fetch, so it is also the way to find out that a
     * firewall rule, a proxy or a certificate is in the way.
     */
    public function checkAction($provider = null)
    {
        $name = (string)$provider;
        $auth = $name !== '' ? (new AuthenticationFactory())->get($name) : null;
        if ($auth === null || !in_array($auth->getType(), ['oidc', 'saml', 'jwt'], true)) {
            $this->response->setStatusCode(404, 'Not Found');
            return ['status' => 'failed', 'message' => gettext('unknown SSO provider')];
        }
        try {
            switch ($auth->getType()) {
                case 'oidc':
                    return $this->checkOidc($auth) + ['status' => 'ok'];
                case 'saml':
                    return $this->checkSaml($auth) + ['status' => 'ok'];
                default:
                    return $this->checkJwt($auth) + ['status' => 'ok'];
            }
        } catch (\Throwable $e) {
            return ['status' => 'failed', 'message' => $e->getMessage()];
        }
    }

    /** What the dashboard widget shows as needing a look. */
    private const ATTENTION_EVENTS = [
        'login_failure', 'rate_limited', 'scim_auth_refused', 'revocation_missed', 'revalidation_failed',
        'idp_unreachable',
    ];

    /**
     * GET /api/sso/diagnostics/summary -- the dashboard widget: open sessions per door,
     * and the failures of the last 24 hours read back from the audit log.
     */
    public function summaryAction()
    {
        $sessions = ['webgui' => 0, 'vpn' => 0, 'portal' => 0];
        foreach (SessionRegistry::listActive() as $entry) {
            $kind = (string)($entry['kind'] ?? 'webgui');
            $sessions[$kind] = ($sessions[$kind] ?? 0) + 1;
        }
        $events = AuditSummary::recent(self::ATTENTION_EVENTS, time() - 86400);
        $counts = array_fill_keys(self::ATTENTION_EVENTS, 0);
        foreach ($events as $event) {
            $counts[$event['event']]++;
        }
        // Read live rather than from the log: a renewed certificate leaves the widget at
        // once, not when yesterday's line ages out.
        $credentials = array_values(array_filter(
            CredentialExpiry::scan(),
            fn($row) => in_array($row['state'], [CredentialExpiry::EXPIRING, CredentialExpiry::EXPIRED], true)
        ));
        return [
            'sessions' => $sessions,
            'counts' => $counts,
            'recent' => array_slice($events, 0, 10),
            'credentials' => $this->credentialRows($credentials),
            // As the last scheduled probe left it: the widget refreshes every 30 s and
            // must not be what reaches out to the IdPs.
            'idps_down' => $this->downRows(),
        ];
    }

    /** GET /api/sso/diagnostics/sessions -- WebGUI sessions os-sso opened. */
    public function sessionsAction()
    {
        $rows = [];
        foreach (SessionRegistry::listActive() as $entry) {
            $rows[] = [
                // A handle, not the session id: enough to name a row, useless as a cookie.
                'id' => (string)($entry['id'] ?? ''),
                // webgui, portal or vpn: what ending this row would take away.
                'kind' => (string)($entry['kind'] ?? 'webgui'),
                'username' => (string)($entry['username'] ?? ''),
                'provider' => (string)($entry['provider'] ?? ''),
                'subject' => (string)($entry['sub'] ?? ''),
                'started' => (int)($entry['started'] ?? 0),
                'expires_at' => (int)($entry['expires_at'] ?? 0),
            ];
        }
        return ['sessions' => $rows, 'total' => count($rows)];
    }

    /**
     * POST /api/sso/diagnostics/endSession/$id -- end one open SSO session.
     *
     * The page could already say who is signed in and until when; ending one of them
     * meant disabling the account or waiting out a timeout. $id is the handle
     * sessionsAction reports, which is a digest of the session id and not the id.
     */
    public function endSessionAction($id = null)
    {
        return $this->ending(fn() => SessionRegistry::destroyById((string)$id));
    }

    /** POST /api/sso/diagnostics/endAllSessions -- end every open SSO session. */
    public function endAllSessionsAction()
    {
        return $this->ending(fn() => SessionRegistry::destroyAll());
    }

    /** Shared POST-only wrapper for the two session-ending actions. */
    private function ending(callable $end): array
    {
        if (!$this->request->isPost()) {
            $this->response->setStatusCode(405, 'Method Not Allowed');
            return ['status' => 'failed', 'message' => gettext('POST required')];
        }
        $this->throwReadOnly();
        $ended = (int)$end();
        AuditLog::event('sessions_ended', ['sessions' => $ended, 'by' => $this->by()], LOG_WARNING);
        if ($ended > 0) {
            \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf(
                'os-sso: %d SSO session(s) ended from the diagnostics page by %s',
                $ended,
                $this->by() ?: 'an administrator'
            ));
        }
        return ['status' => 'ok', 'ended' => $ended];
    }

    /**
     * POST /api/sso/diagnostics/flushCaches -- drop the cached discovery documents,
     * JWKS, SAML metadata and icons, so the next login refetches everything.
     */
    public function flushCachesAction()
    {
        if (!$this->request->isPost()) {
            $this->response->setStatusCode(405, 'Method Not Allowed');
            return ['status' => 'failed', 'message' => gettext('POST required')];
        }
        $this->throwReadOnly();
        $removed = 0;
        foreach (['oidc', 'jwt', 'saml-md', 'icons'] as $bucket) {
            try {
                foreach (glob(StateDir::path($bucket) . '/*.json') ?: [] as $file) {
                    $removed += (int)@unlink($file);
                }
            } catch (\RuntimeException $e) {
                // directory unavailable: nothing cached there to drop
            }
        }
        AuditLog::event('caches_flushed', ['files' => $removed, 'by' => $this->by()]);
        return ['status' => 'ok', 'removed' => $removed];
    }

    private function by(): string
    {
        return (string)($this->getUserName() ?? '');
    }

    /* ------------------------------------------------------------------ */

    private function checkOidc($auth): array
    {
        $protocol = new OidcProtocol([
            'provider' => '',
            'issuer' => $auth->ssoIssuer,
            'client_id' => $auth->ssoClientId,
            'client_secret' => $auth->ssoClientSecret,
            // So the reported token_auth_method is the one a login would really use,
            // not what "auto" would have negotiated.
            'token_auth_method' => $auth->ssoTokenAuthMethod,
            'assertion_alg' => $auth->ssoAssertionAlg,
            'private_key' => $auth->ssoPrivateKey,
            'private_key_id' => $auth->ssoPrivateKeyId,
            'tls_cert' => $auth->ssoMtlsCert,
            'tls_key' => $auth->ssoMtlsKey,
        ]);
        $disco = $protocol->describe();
        return [
            'issuer' => (string)($disco['issuer'] ?? ''),
            'authorization_endpoint' => (string)($disco['authorization_endpoint'] ?? ''),
            'token_endpoint' => (string)($disco['token_endpoint'] ?? ''),
            'userinfo_endpoint' => (string)($disco['userinfo_endpoint'] ?? ''),
            'end_session_endpoint' => (string)($disco['end_session_endpoint'] ?? ''),
            'jwks_uri' => (string)($disco['jwks_uri'] ?? ''),
            'signing_keys' => (int)($disco['signing_keys'] ?? 0),
            'token_auth_method' => (string)($disco['token_auth_method'] ?? ''),
        ];
    }

    private function checkSaml($auth): array
    {
        $url = trim((string)($auth->ssoIdpMetadataUrl ?? ''));
        if ($url === '') {
            return [
                'source' => gettext('manual configuration'),
                'entity_id' => (string)$auth->ssoIdpEntityId,
                'sso_url' => (string)$auth->ssoIdpSsoUrl,
                'slo_url' => (string)($auth->ssoIdpSloUrl ?: $auth->ssoIdpSsoUrl),
                'certificates' => trim((string)$auth->ssoIdpX509) !== '' ? 1 : 0,
            ];
        }
        $signed = trim((string)($auth->ssoIdpMetadataCert ?? '')) !== '';
        $meta = SamlMetadata::fetch($url, (string)$auth->ssoIdpEntityId, (string)($auth->ssoIdpMetadataCert ?? ''));
        return [
            'source' => $signed ? gettext('metadata document (signature verified)') : gettext('metadata document'),
            'entity_id' => $meta['entity_id'],
            'sso_url' => $meta['sso_url'],
            'slo_url' => $meta['slo_url'],
            'certificates' => max(count($meta['x509_signing']), $meta['x509'] !== '' ? 1 : 0),
        ];
    }

    private function checkJwt($auth): array
    {
        $jwks = trim((string)$auth->ssoJwtJwksUrl);
        if ($jwks === '') {
            return [
                'source' => gettext('static public key'),
                'issuer' => (string)$auth->ssoJwtIssuer,
                'audience' => (string)$auth->ssoJwtAudience,
                'signing_keys' => trim((string)$auth->ssoJwtPublicKey) !== '' ? 1 : 0,
            ];
        }
        $doc = json_decode((string)$this->fetchJson($jwks), true);
        return [
            'source' => gettext('JWKS endpoint'),
            'issuer' => (string)$auth->ssoJwtIssuer,
            'audience' => (string)$auth->ssoJwtAudience,
            'jwks_uri' => $jwks,
            'signing_keys' => is_array($doc) ? count((array)($doc['keys'] ?? [])) : 0,
        ];
    }

    /** Minimal verified https GET, only used by the JWKS check above. */
    private function fetchJson(string $url): string
    {
        if (stripos($url, 'https://') !== 0) {
            throw new \RuntimeException('JWKS URL must be https');
        }
        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT => 8,
            CURLOPT_TIMEOUT => 8,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_NOPROGRESS => false,
            CURLOPT_PROGRESSFUNCTION => fn($c, $dt, $dn) => $dn > self::MAX_HTTP_BODY ? 1 : 0,
        ]);
        $body = curl_exec($ch);
        $err = curl_error($ch);
        $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        if ($body === false) {
            throw new \RuntimeException('JWKS fetch failed: ' . $err);
        }
        if ($code < 200 || $code >= 300) {
            throw new \RuntimeException('JWKS HTTP ' . $code);
        }
        return (string)$body;
    }

    /** The URLs an operator has to register at the IdP for this provider. */
    private function urlsFor(string $type, string $base, string $name, bool $scim = false): array
    {
        $q = '?provider=' . rawurlencode($name);
        switch ($type) {
            case 'oidc':
                $urls = [
                    gettext('Redirect / callback') => $base . '/api/sso/oidc/callback',
                    gettext('Back-channel logout') => $base . '/api/sso/oidc/backchannel' . $q,
                    // Entra ID only offers this one (no back-channel); register it there.
                    gettext('Front-channel logout') => $base . '/api/sso/oidc/frontchannel' . $q,
                    gettext('Post-logout redirect') => $base . OidcProtocol::POST_LOGOUT_PATH,
                    // Only of interest with private_key_jwt, but cheap to always show:
                    // it is where the IdP reads our client public key from.
                    gettext('Client JWKS') => $base . '/api/sso/oidc/jwks' . $q,
                    // Only with a request object by reference; Keycloak wants it registered.
                    gettext('Request object URI') => $base . '/api/sso/oidc/request',
                    // What the login button opens; the way in when the button is hidden,
                    // and the "initiate login URI" an IdP app launcher wants.
                    gettext('Login (direct link)') => $base . '/api/sso/oidc/login' . $q,
                ];
                break;
            case 'saml':
                $urls = [
                    gettext('ACS') => $base . '/api/sso/saml/acs' . $q,
                    gettext('EntityID / metadata') => $base . '/api/sso/saml/metadata' . $q,
                    gettext('SLO') => $base . '/api/sso/saml/slo' . $q,
                    gettext('Login (direct link)') => $base . '/api/sso/saml/login' . $q,
                ];
                break;
            default:
                $urls = [gettext('Forward-auth login') => $base . '/api/sso/jwt/login' . $q];
                break;
        }
        if ($scim) {
            // One base URL for every provider: the bearer token is what says which
            // one a request belongs to.
            $urls[gettext('SCIM base URL')] = $base . '/api/sso/scim';
        }
        return $urls;
    }

    /** The providers the last scheduled probe found down, longest first. */
    private function downRows(): array
    {
        $rows = [];
        foreach (IdpHealth::status() as $name => $row) {
            if (($row['state'] ?? '') === IdpHealth::DOWN) {
                $rows[] = ['provider' => (string)$name, 'since' => (int)$row['since'], 'error' => (string)($row['error'] ?? '')];
            }
        }
        usort($rows, fn($a, $b) => $a['since'] <=> $b['since']);
        return $rows;
    }

    /** The fields of a CredentialExpiry row the pages show, soonest first. */
    private function credentialRows(array $rows): array
    {
        usort($rows, fn($a, $b) => $a['expires_at'] <=> $b['expires_at']);
        return array_map(fn($row) => [
            'provider' => $row['provider'],
            'credential' => $row['credential'],
            'subject' => $row['subject'],
            'expires_at' => $row['expires_at'],
            'days_left' => $row['days_left'],
            'state' => $row['state'],
        ], $rows);
    }

    /** @return \SimpleXMLElement[] */
    private function ssoServers(): array
    {
        $out = [];
        $cnf = Config::getInstance()->object();
        foreach (($cnf->system->authserver ?? []) as $server) {
            if (in_array((string)$server->type, ['oidc', 'saml', 'jwt'], true)) {
                $out[] = $server;
            }
        }
        return $out;
    }
}
