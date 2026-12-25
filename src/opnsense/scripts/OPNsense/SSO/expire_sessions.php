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

// First ask the IdPs that revalidate whether they still stand behind their sessions,
// then end what is past its time.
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

// Elevated groups held past their step-up's time.
$lowered = Elevation::expire();
if ($lowered > 0) {
    \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf('os-sso: ended %d elevation(s) past their time', $lowered));
}
echo sprintf("ended %d elevation(s)\n", $lowered);

// API keys a token exchange handed out, past their time.
$deleted = ApiKeyRecords::expire();
if ($deleted > 0) {
    \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf('os-sso: deleted %d exchanged API key(s) past their time', $deleted));
}
echo sprintf("deleted %d API key(s)\n", $deleted);

// Accounts os-sso created that nobody has signed in to for their provider's limit.
try {
    $idle = InactiveAccounts::sweep();
    echo sprintf("disabled %d inactive account(s)\n", $idle);
} catch (\Throwable $e) {
    \OPNsense\SSO\Syslog::write(LOG_ERR, 'os-sso: inactive account sweep failed: ' . $e->getMessage());
}

$killed = SessionRegistry::sweep();
if ($killed > 0) {
    \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf('os-sso: ended %d expired SSO session(s)', $killed));
}
echo sprintf("expired %d session(s)\n", $killed);

// Certificates and client secrets that end soon: one audit line each a day, so syslog
// and whatever watches it hear about it before the logins stop.
try {
    $warned = CredentialExpiry::report();
    echo sprintf("reported %d expiring credential(s)\n", $warned);
} catch (\Throwable $e) {
    \OPNsense\SSO\Syslog::write(LOG_ERR, 'os-sso: credential expiry check failed: ' . $e->getMessage());
}

// A server that accounts are bound to and that now names another IdP.
try {
    echo sprintf("reported %d changed IdP(s)\n", IssuerWatch::run());
} catch (\Throwable $e) {
    \OPNsense\SSO\Syslog::write(LOG_ERR, 'os-sso: IdP change check failed: ' . $e->getMessage());
}

// Account changes the HA peer has not received yet: the peer was down, or the run
// that should have pushed them died. The changes this sweep made started their own.
try {
    if (HaSync::stale()) {
        echo sprintf("HA sync of a pending change: %s\n", HaSync::run());
    }
} catch (\Throwable $e) {
    \OPNsense\SSO\Syslog::write(LOG_ERR, 'os-sso: HA sync retry failed: ' . $e->getMessage());
}

// Whether each IdP still answers: a change either way is one audit line, so the outage
// is known before somebody needs to sign in. Last, as it is the step that can wait on
// the network.
try {
    $health = IdpHealth::run();
    echo sprintf("probed %d IdP(s): %d down\n", $health['probed'], $health['down']);
} catch (\Throwable $e) {
    \OPNsense\SSO\Syslog::write(LOG_ERR, 'os-sso: IdP reachability check failed: ' . $e->getMessage());
}
