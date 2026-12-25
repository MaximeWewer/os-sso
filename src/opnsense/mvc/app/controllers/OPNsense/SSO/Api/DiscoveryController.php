<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\SSO\HomeRealm;
use OPNsense\SSO\HtmlPage;
use OPNsense\SSO\RateLimiter;
use OPNsense\SSO\ServiceScope;

/**
 * The e-mail box of the WebGUI sign-in page: sends the browser to the provider that
 * serves the address's domain (HomeRealm). Pre-auth, since it runs before anyone has
 * signed in; it only ever redirects to one of this firewall's own login endpoints,
 * which do all the checking.
 */
class DiscoveryController extends ApiControllerBase
{
    public function doAuth()
    {
        return true;
    }

    /** A plain GET navigation from the login page's form: no CSRF token to carry. */
    public function beforeExecuteRoute($dispatcher)
    {
        return true;
    }

    /** GET /api/sso/discovery/login?email=<address> */
    public function loginAction()
    {
        if (!$this->request->isGet()) {
            $this->response->setStatusCode(405, 'Method Not Allowed');
            return gettext('GET required');
        }
        try {
            RateLimiter::hit('discovery', (string)($_SERVER['REMOTE_ADDR'] ?? ''), 60);
        } catch (\Throwable $e) {
            $this->response->setStatusCode(429, 'Too Many Requests');
            return gettext('Too many attempts, try again in a minute.');
        }
        $address = (string)($this->request->get('email') ?? '');
        $provider = HomeRealm::providerFor($address, ServiceScope::WEBGUI);
        if ($provider !== null) {
            $this->response->redirect(HomeRealm::loginUrl($provider, $address), true);
            return gettext('Redirecting to identity provider...');
        }
        $this->response->setStatusCode(404, 'Not Found');
        foreach (HtmlPage::headers('') as $header => $value) {
            $this->response->setHeader($header, $value);
        }
        return HtmlPage::notice(
            gettext('No sign-in for this address'),
            HomeRealm::domainOf($address) === ''
                ? gettext('Enter your full e-mail address, such as name@example.com.')
                : gettext('No sign-in provider is set up for addresses at this domain. Use a login button, or your local account.'),
            '/'
        );
    }
}
