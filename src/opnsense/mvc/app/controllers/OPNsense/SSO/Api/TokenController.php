<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO\Api;

use OPNsense\Auth\AuthenticationFactory;
use OPNsense\Base\ApiControllerBase;
use OPNsense\SSO\ApiTokenExchange;
use OPNsense\SSO\AuditLog;
use OPNsense\SSO\RateLimiter;
use OPNsense\SSO\Protocol\JwtProtocol;

/**
 * POST /api/sso/token/exchange -- a workload's JWT in, a short-lived OPNsense API key out
 * (ApiTokenExchange).
 *
 *   curl -d provider=github -d subject_token="$JWT" https://fw/api/sso/token/exchange
 *   {"api_key":"…","api_secret":"…","username":"ci-deploy","expires_in":900,…}
 *
 * The caller has no session and no API key yet -- the token is the credential -- so the
 * WebGUI's session and CSRF gate is bypassed here, as for the other machine endpoints.
 * What a refusal says is deliberately the same whatever the reason; the reason is in the
 * audit log.
 */
class TokenController extends ApiControllerBase
{
    private const MAX_BODY = 65536;

    public function doAuth()
    {
        return true;
    }

    public function beforeExecuteRoute($dispatcher)
    {
        return true;
    }

    public function exchangeAction()
    {
        $this->response->setContentType('application/json', 'UTF-8');
        $this->response->setHeader('Cache-Control', 'no-store');
        $ip = (string)($_SERVER['REMOTE_ADDR'] ?? '');
        $provider = '';
        try {
            if (!$this->request->isPost()) {
                throw new \RuntimeException('the token exchange takes a POST');
            }
            RateLimiter::hit('api-token', $ip, 30);
            $input = $this->input();
            $provider = (string)($input['provider'] ?? '');
            $auth = $provider !== '' ? (new AuthenticationFactory())->get($provider) : null;
            if ($auth === null || $auth->getType() !== 'jwt') {
                throw new \RuntimeException('unknown JWT provider');
            }
            if (empty($auth->ssoApiExchange)) {
                throw new \RuntimeException(sprintf("'%s' does not exchange tokens for API keys", $provider));
            }
            $identity = JwtProtocol::forServer($auth)->verify((string)($input['subject_token'] ?? ''));
            $identity->authServer = $provider;
            $out = (new ApiTokenExchange())->exchange($auth, $provider, $identity, $ip);
            return json_encode($out + ['token_type' => 'opnsense-api-key'], JSON_UNESCAPED_SLASHES);
        } catch (\Throwable $e) {
            AuditLog::event('login_failure', [
                'protocol' => 'api-exchange',
                'provider' => $provider,
                'reason' => $e->getMessage(),
                'ip' => $ip,
            ], LOG_WARNING);
            $this->response->setStatusCode(400, 'Bad Request');
            return json_encode(['error' => 'invalid_grant', 'error_description' => 'the token was refused']);
        }
    }

    /** The form or JSON body, bounded. */
    private function input(): array
    {
        if (!empty($_POST)) {
            return $_POST;
        }
        $raw = (string)$this->request->getRawBody();
        if (strlen($raw) > self::MAX_BODY) {
            throw new \RuntimeException('request body too large');
        }
        $json = json_decode($raw, true);
        return is_array($json) ? $json : [];
    }
}
