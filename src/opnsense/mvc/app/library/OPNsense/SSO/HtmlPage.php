<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/**
 * Response headers for the handful of HTML pages this plugin renders itself: the
 * "you are connected" and "VPN authorized" pages, the sign-out confirmation and the
 * signed-out page after it, and the self-submitting form that carries a SAML
 * AuthnRequest over the HTTP-POST binding.
 *
 * They are served from the firewall's own origin, at moments that matter -- one asks
 * for a click that ends a session, another bounces off-site, the third posts to the
 * IdP. None of them is ever a frame, so say so: a framed sign-out button is a
 * one-click logout for any page that embeds it, and the rest of the policy keeps a
 * page that loads nothing from loading anything.
 */
final class HtmlPage
{
    /**
     * @param string $formAction where this page's form may post: "'self'" for our own
     *               endpoints, an absolute URL for the SAML POST binding, '' when the
     *               page has no form at all
     * @param bool $inlineScript the page carries inline script (the POST binding form
     *             submits itself, so that one does)
     * @return array<string,string>
     */
    public static function headers(string $formAction = "'self'", bool $inlineScript = false): array
    {
        $policy = ["default-src 'none'", "style-src 'unsafe-inline'", "base-uri 'none'", "frame-ancestors 'none'"];
        if ($inlineScript) {
            $policy[] = "script-src 'unsafe-inline'";
        }
        $policy[] = 'form-action ' . ($formAction === '' ? "'none'" : $formAction);

        return [
            'Content-Type' => 'text/html; charset=UTF-8',
            'X-Frame-Options' => 'DENY',
            'X-Content-Type-Options' => 'nosniff',
            'Cache-Control' => 'no-store',
            'Content-Security-Policy' => implode('; ', $policy),
        ];
    }

    /**
     * The page a browser lands on after logging out at the IdP: it moves on to the
     * WebGUI login without carrying the IdP's address along.
     *
     * Coming straight back from the IdP, the request for the login page carries the
     * IdP as its Referer, and core refuses a session-less request whose Referer is
     * not one of the firewall's own hostnames ("The HTTP_REFERER ... does not match
     * the predefined settings", issue #10). One hop through this page, served and
     * marked no-referrer, makes the next request arrive with no Referer at all,
     * which that check lets through -- without anyone turning it off.
     *
     * Serve it with headers('') plus `Referrer-Policy: no-referrer`.
     *
     * @param string $to where to go next; reduced to a same-site path
     */
    public static function signedOut(string $to = '/'): string
    {
        $to = htmlspecialchars(ReturnUrl::sanitize($to), ENT_QUOTES);
        $title = htmlspecialchars(gettext('Signed out'), ENT_QUOTES);
        $body = htmlspecialchars(gettext('You have been signed out.'), ENT_QUOTES);
        $link = htmlspecialchars(gettext('Back to the login page'), ENT_QUOTES);
        return "<!doctype html><html><head><meta charset='utf-8'><title>{$title}</title>"
            . "<meta name='referrer' content='no-referrer'>"
            . "<meta http-equiv='refresh' content='0;url={$to}'>"
            . "<style>body{font-family:sans-serif;text-align:center;margin-top:4em}</style>"
            . "</head><body><h2>{$title}</h2><p>{$body}</p>"
            . "<p><a rel='noreferrer' href='{$to}'>{$link}</a></p>"
            . "</body></html>";
    }

    /**
     * A short message with a way back, for a request that cannot go where it asked.
     * Serve it with headers('').
     *
     * @param string $back where the link leads; reduced to a same-site path
     */
    public static function notice(string $title, string $message, string $back = '/'): string
    {
        $back = htmlspecialchars(ReturnUrl::sanitize($back), ENT_QUOTES);
        $title = htmlspecialchars($title, ENT_QUOTES);
        $message = htmlspecialchars($message, ENT_QUOTES);
        $link = htmlspecialchars(gettext('Back to the login page'), ENT_QUOTES);
        return "<!doctype html><html><head><meta charset='utf-8'><title>{$title}</title>"
            . "<style>body{font-family:sans-serif;text-align:center;margin-top:4em}</style>"
            . "</head><body><h2>{$title}</h2><p>{$message}</p>"
            . "<p><a href='{$back}'>{$link}</a></p>"
            . "</body></html>";
    }

    /** The origin a URL belongs to, for a form-action policy ('' when unusable). */
    public static function originOf(string $url): string
    {
        $parts = parse_url($url);
        $scheme = strtolower((string)($parts['scheme'] ?? ''));
        if (!in_array($scheme, ['http', 'https'], true) || empty($parts['host'])) {
            return '';
        }
        return $scheme . '://' . strtolower((string)$parts['host'])
            . (isset($parts['port']) ? ':' . (int)$parts['port'] : '');
    }
}
