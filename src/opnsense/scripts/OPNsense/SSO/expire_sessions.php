#!/usr/local/bin/php
<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * End what os-sso granted and should not still hold: an access past its absolute
 * lifetime, one belonging to an account that has since been disabled, and the records
 * of sessions that are gone anyway.
 *
 * The WebGUI's own timeout is an IDLE timeout: someone who keeps a tab open keeps the
 * session, however long ago -- and under whatever group membership -- they logged in.
 * A maximum session lifetime is what forces them back through the IdP, and nothing in
 * a request-driven plugin can enforce it on a session that never makes a request to
 * us -- least of all a captive-portal client or a VPN tunnel, which never make one at
 * all. Hence this: the plugin schedules it for itself under System > Settings > Cron
 * ("os-sso: expire SSO sessions"), and it also runs opportunistically on every SSO
 * login.
 */

require_once 'config.inc';
require_once 'util.inc';

use OPNsense\SSO\ApiKeyRecords;
use OPNsense\SSO\CredentialExpiry;
use OPNsense\SSO\Elevation;
use OPNsense\SSO\HaSync;
use OPNsense\SSO\IdpHealth;
use OPNsense\SSO\InactiveAccounts;
use OPNsense\SSO\IssuerWatch;
use OPNsense\SSO\SessionRegistry;
use OPNsense\SSO\SessionRevalidator;

// Each step on its own: one that fails is logged and the next ones still run. What the
// firewall can end by itself comes first, so that a slow or unreachable IdP never delays
// the end of an elevation or of an API key.
$step = static function (string $what, callable $run): void {
    try {
        $run();
    } catch (\Throwable $e) {
        \OPNsense\SSO\Syslog::write(LOG_ERR, sprintf('os-sso: %s failed: %s', $what, $e->getMessage()));
        echo sprintf("%s failed: %s\n", $what, $e->getMessage());
    }
};

// Elevated groups held past their step-up's time.
$step('ending elevations', static function (): void {
    $lowered = Elevation::expire();
    if ($lowered > 0) {
        \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf('os-sso: ended %d elevation(s) past their time', $lowered));
    }
    echo sprintf("ended %d elevation(s)\n", $lowered);
});

// API keys a token exchange handed out, past their time.
$step('deleting exchanged API keys', static function (): void {
    $deleted = ApiKeyRecords::expire();
    if ($deleted > 0) {
        \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf('os-sso: deleted %d exchanged API key(s) past their time', $deleted));
    }
    echo sprintf("deleted %d API key(s)\n", $deleted);
});

// Accounts os-sso created that nobody has signed in to for their provider's limit.
$step('inactive account sweep', static function (): void {
    echo sprintf("disabled %d inactive account(s)\n", InactiveAccounts::sweep());
});

$step('session sweep', static function (): void {
    $killed = SessionRegistry::sweep();
    if ($killed > 0) {
        \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf('os-sso: ended %d expired SSO session(s)', $killed));
    }
    echo sprintf("expired %d session(s)\n", $killed);
});

// Certificates and client secrets that end soon: one audit line each a day, so syslog
// and whatever watches it hear about it before the logins stop.
$step('credential expiry check', static function (): void {
    echo sprintf("reported %d expiring credential(s)\n", CredentialExpiry::report());
});

// A server that accounts are bound to and that now names another IdP.
$step('IdP change check', static function (): void {
    echo sprintf("reported %d changed IdP(s)\n", IssuerWatch::run());
});

// From here on, the steps that wait on the network. First ask the IdPs that revalidate
// whether they still stand behind the sessions that are left.
$step('session revalidation', static function (): void {
    $asked = SessionRevalidator::run();
    if ($asked['revoked'] > 0) {
        \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf('os-sso: ended %d SSO session(s) the IdP no longer stands behind', $asked['revoked']));
    }
    echo sprintf(
        "revalidated %d session(s): %d revoked, %d not reachable\n",
        $asked['asked'],
        $asked['revoked'],
        $asked['failed']
    );
});

// Account changes the HA peer has not received yet: the peer was down, or the run
// that should have pushed them died. The changes this sweep made started their own.
$step('HA sync retry', static function (): void {
    if (HaSync::stale()) {
        echo sprintf("HA sync of a pending change: %s\n", HaSync::run());
    }
});

// Whether each IdP still answers: a change either way is one audit line, so the outage
// is known before somebody needs to sign in.
$step('IdP reachability check', static function (): void {
    $health = IdpHealth::run();
    echo sprintf("probed %d IdP(s): %d down\n", $health['probed'], $health['down']);
});
