<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use OPNsense\SSO\SignedInLogin;

T::group('SignedInLogin: a signed-in user\'s WebGUI login link lands, the rest is refused');

/** Run with one Sec-Fetch-Dest value in place (null: header absent). */
$withSignedInDest = function (?string $dest, callable $fn) {
    $previous = $_SERVER['HTTP_SEC_FETCH_DEST'] ?? null;
    if ($dest === null) {
        unset($_SERVER['HTTP_SEC_FETCH_DEST']);
    } else {
        $_SERVER['HTTP_SEC_FETCH_DEST'] = $dest;
    }
    try {
        return $fn();
    } finally {
        if ($previous === null) {
            unset($_SERVER['HTTP_SEC_FETCH_DEST']);
        } else {
            $_SERVER['HTTP_SEC_FETCH_DEST'] = $previous;
        }
    }
};

$default = fn() => '/ui/firewall';
$unknown = function () {
    throw new \RuntimeException('unknown OIDC provider');
};

$withSignedInDest('document', function () use ($default, $unknown) {
    eq('/ui/diagnostics', SignedInLogin::landing('', '', '/ui/diagnostics', $default), 'the requested page wins');
    eq('/ui/firewall', SignedInLogin::landing('', '', '', $default), 'else the provider default');
    eq('/', SignedInLogin::landing('', '', '', fn() => ''), 'else the dashboard');
    eq('/', SignedInLogin::landing('', '', '', $unknown), 'an unknown provider falls back to the dashboard');
    eq('/', SignedInLogin::landing('', '', 'https://evil.example/', fn() => ''), 'an off-site url is not followed');
    eq(null, SignedInLogin::landing('abc123', '', '/ui/x', $default), 'a VPN login is refused');
    eq(null, SignedInLogin::landing('', '0', '/ui/x', $default), 'a portal login is refused');
});

$withSignedInDest(null, fn() => eq(
    '/ui/x',
    SignedInLogin::landing('', '', '/ui/x', fn() => ''),
    'no Sec-Fetch-Dest is treated as a navigation'
));

foreach (['image', 'iframe', 'empty'] as $dest) {
    $withSignedInDest($dest, fn() => eq(
        null,
        SignedInLogin::landing('', '', '/ui/x', fn() => ''),
        "a request made for a {$dest} is refused"
    ));
}

// A refused request never looks up the provider.
$withSignedInDest('image', function () {
    $called = false;
    SignedInLogin::landing('', '', '', function () use (&$called) {
        $called = true;
        return '';
    });
    falsy($called, 'the provider is not looked up for a refused request');
});
