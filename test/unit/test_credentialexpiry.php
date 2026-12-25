<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * A certificate or a client secret that runs out stops every login it carries. What is
 * checked here: the date is read from the credential where it has one, the state flips
 * at the right day, a rollover in progress is not an alarm, and the audit log hears
 * about each credential once a day rather than every ten minutes.
 */

use OPNsense\SSO\AuditLog;
use OPNsense\SSO\CredentialExpiry;

/** A self-signed certificate valid for $days from now, as PEM. */
function expiryCert(string $cn, int $days): string
{
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $csr = openssl_csr_new(['commonName' => $cn], $key, ['digest_alg' => 'sha256']);
    $crt = openssl_csr_sign($csr, null, $key, $days, ['digest_alg' => 'sha256']);
    openssl_x509_export($crt, $pem);
    return $pem;
}

/** config.xml with the given authservers. */
function expiryTree(array $servers): void
{
    $root = new \SimpleXMLElement('<opnsense><system/></opnsense>');
    foreach ($servers as $fields) {
        $node = $root->system->addChild('authserver');
        foreach ($fields as $key => $value) {
            $node->addChild($key, htmlspecialchars($value, ENT_XML1));
        }
    }
    \OPNsense\Core\Config::useTree($root);
}

T::group('CredentialExpiry: reading the date off a credential');

$pem = expiryCert('idp.example.test', 365);
$certs = CredentialExpiry::certificates($pem);
eq(1, count($certs), 'a PEM certificate is read');
eq('idp.example.test', $certs[0]['subject'] ?? null, 'with its common name');
truthy(abs(($certs[0]['expires_at'] ?? 0) - (time() + 365 * 86400)) < 120, 'and its notAfter');

$bare = preg_replace('/-----[^-]+-----|\s+/', '', $pem);
eq(1, count(CredentialExpiry::certificates($bare)), 'the bare base64 body SAML metadata carries is read too');
eq(2, count(CredentialExpiry::certificates($pem . "\n" . expiryCert('next', 700))), 'every certificate of a bundle counts');

$key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
$public = openssl_pkey_get_details($key)['key'];
eq([], CredentialExpiry::certificates($public), 'a bare public key has no date');
eq([], CredentialExpiry::certificates('not a certificate at all'), 'garbage yields nothing');
eq([], CredentialExpiry::certificates(''), 'nor does an empty field');

eq(gmmktime(0, 0, 0, 3, 1, 2027), CredentialExpiry::parseDate('2027-03-01'), 'a date is the start of that day, UTC');
eq(null, CredentialExpiry::parseDate('2027-02-30'), 'a day that does not exist is refused');
eq(null, CredentialExpiry::parseDate('01/03/2027'), 'only YYYY-MM-DD is read');
eq([], CredentialExpiry::validateDate(''), 'the date field may stay empty');
eq(1, count(CredentialExpiry::validateDate('next year')), 'but not hold anything else');

T::group('CredentialExpiry: state by day');

$now = gmmktime(12, 0, 0, 6, 15, 2027);
$day = fn(int $offset) => gmdate('Y-m-d', $now + $offset * 86400);
$state = function (string $date) use ($now) {
    expiryTree([['type' => 'oidc', 'name' => 'entra', 'sso_client_secret_expires' => $date]]);
    $rows = CredentialExpiry::scan($now);
    return [$rows[0]['state'] ?? null, $rows[0]['days_left'] ?? null];
};
eq(['ok', 45], $state($day(46)), 'a secret 46 days out is fine');
eq(['expiring', 29], $state($day(30)), 'within the month it is reported');
eq(['expiring', 0], $state($day(1)), 'the last day still counts as expiring');
eq(['expired', -1], $state($day(0)), 'from the morning of its date it has expired');

expiryTree([['type' => 'oidc', 'name' => 'kc', 'sso_client_secret' => 'x']]);
eq([], CredentialExpiry::scan($now), 'a secret with no date written is not guessed at');

expiryTree([
    ['type' => 'saml', 'name' => 'adfs', 'sso_sp_cert' => $pem, 'sso_idp_x509' => $bare],
    ['type' => 'jwt', 'name' => 'proxy', 'sso_jwt_public_key' => $public],
    ['type' => 'ldap', 'name' => 'ad', 'sso_sp_cert' => $pem],
]);
$rows = CredentialExpiry::scan(time() + 340 * 86400);
eq(['idp_certificate', 'sp_certificate'], array_column($rows, 'credential'), 'SAML certificates are read, a JWT public key and non-SSO servers are not');
eq(['expiring', 'expiring'], array_column($rows, 'state'), 'and flagged in their last month');

T::group('CredentialExpiry: a key rollover is not an alarm');

$roll = new ReflectionMethod(CredentialExpiry::class, 'markRollover');
$roll->setAccessible(true);
$old = ['state' => 'expiring'];
$new = ['state' => 'ok'];
eq(['replaced', 'ok'], array_column($roll->invoke(null, [$old, $new]), 'state'), 'an old certificate next to a healthy one is being replaced');
eq(['expiring', 'expired'], array_column($roll->invoke(null, [$old, ['state' => 'expired']]), 'state'), 'with no healthy one left, both are reported');

T::group('CredentialExpiry: one audit line per credential and day');

$lines = [];
AuditLog::$sink = function (int $priority, string $line) use (&$lines) {
    $lines[] = [$priority, $line];
};
CredentialExpiry::$stateFile = tempnam(sys_get_temp_dir(), 'sso-expiry');
@unlink(CredentialExpiry::$stateFile);

expiryTree([
    ['type' => 'oidc', 'name' => 'entra', 'sso_client_secret_expires' => $day(10)],
    ['type' => 'oidc', 'name' => 'old', 'sso_client_secret_expires' => $day(-3)],
    ['type' => 'oidc', 'name' => 'fine', 'sso_client_secret_expires' => $day(200)],
]);
eq(2, CredentialExpiry::report($now), 'the expiring and the expired one are reported');
eq(
    [LOG_WARNING, 'os-sso: event=credential_expiring provider=entra credential=client_secret expires=' . $day(10) . ' days_left=9'],
    $lines[0] ?? null,
    'an expiring secret is a warning naming its provider and date'
);
eq(LOG_ERR, $lines[1][0] ?? null, 'an expired one is an error');
truthy(str_contains($lines[1][1] ?? '', 'event=credential_expired provider=old'), 'named credential_expired');

eq(0, CredentialExpiry::report($now + 600), 'the next sweep the same day stays quiet');
eq(2, CredentialExpiry::report($now + 86400), 'the next day it is said again');

$lines = [];
expiryTree([['type' => 'oidc', 'name' => 'entra', 'sso_client_secret_expires' => $day(1)]]);
eq(1, CredentialExpiry::report($now + 86400 + 60), 'said in the morning as expiring');
eq(0, CredentialExpiry::report($now + 86400 + 600), 'once');
$lines = [];
expiryTree([['type' => 'oidc', 'name' => 'entra', 'sso_client_secret_expires' => $day(1)]]);
eq(1, CredentialExpiry::report($now + 86400 + 13 * 3600), 'but running out the same day is said again');
truthy(str_contains($lines[0][1] ?? '', 'event=credential_expired'), 'as expired');

expiryTree([['type' => 'oidc', 'name' => 'entra', 'sso_client_secret_expires' => $day(400)]]);
CredentialExpiry::report($now + 2 * 86400);
eq([], json_decode((string)file_get_contents(CredentialExpiry::$stateFile), true), 'a renewed secret is forgotten');

@unlink(CredentialExpiry::$stateFile);
CredentialExpiry::$stateFile = null;
AuditLog::$sink = null;
