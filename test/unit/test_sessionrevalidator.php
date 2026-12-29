<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The IdP asked again, every few minutes, whether it still stands behind a session:
 * a refusal or a lost group ends the access, an outage ends nothing.
 */

use OPNsense\SSO\AuditLog;
use OPNsense\SSO\NormalizedIdentity;
use OPNsense\SSO\Protocol\OidcErrorResponse;
use OPNsense\SSO\SessionRegistry;
use OPNsense\SSO\SessionRevalidator;

if (!stateDirUsable()) {
    T::group('SessionRevalidator');
    T::skip('the whole group', 'needs a writable /var/db/os-sso');
    return;
}

/** A protocol whose refresh() answers what the case wants, and remembers what it was asked. */
final class FakeRefresher
{
    public array $asked = [];

    /** @param callable $answer fn(string $token): array, or throws */
    public function __construct(private $answer)
    {
    }

    public function refresh(string $token, string $dpop): array
    {
        $this->asked[] = [$token, $dpop];
        return ($this->answer)($token);
    }
}

function refreshId(string $sub, array $groups): NormalizedIdentity
{
    $id = new NormalizedIdentity('kc');
    $id->subject = $sub;
    $id->groups = $groups;
    return $id;
}

function grantWithRefresh(string $user, string $token = 'rt1'): void
{
    SessionRegistry::recordGrant([
        'kind' => SessionRegistry::PORTAL, 'username' => $user, 'provider' => 'kc', 'sub' => 'sub-' . $user,
        'cp_session' => 'cp-' . $user, 'zone' => '1', 'refresh_token' => $token, 'dpop_key' => '',
    ]);
}

$auth = new stdClass();
$auth->ssoRevalidateMinutes = 10;
$auth->ssoRequiredGroups = ['staff'];
$later = time() + 601;
$events = [];
AuditLog::$sink = function (int $priority, string $line) use (&$events) {
    $events[] = $line;
};

T::group('SessionRevalidator: the record keeps what a revalidation needs, and never shows it');

SessionRegistry::destroyAll();
grantWithRefresh('alice');
$row = SessionRegistry::listActive()[0] ?? [];
falsy(isset($row['refresh']), 'the refresh token is not on the diagnostics view');
truthy(($row['revalidated'] ?? 0) > 0, 'when the IdP last vouched for it is');
eq(1, count(SessionRegistry::refreshable()), 'and the revalidation finds it');

T::group('SessionRevalidator: what the IdP answers decides');

$fake = new FakeRefresher(fn() => ['refresh_token' => 'rt2', 'identity' => refreshId('sub-alice', ['staff'])]);
eq(['asked' => 0, 'revoked' => 0, 'failed' => 0], SessionRevalidator::run(fn() => [$auth, $fake]), 'not asked again before the interval');
eq(['asked' => 1, 'revoked' => 0, 'failed' => 0], SessionRevalidator::run(fn() => [$auth, $fake], $later), 'asked once it has passed');
eq([['rt1', '']], $fake->asked, 'with the recorded token');
eq('rt2', array_values(SessionRegistry::refreshable())[0]['refresh']['token'] ?? '', 'and the rotated one is kept for next time');

$fake = new FakeRefresher(fn() => throw new RuntimeException('OIDC: https://idp/token returned: HTTP 503'));
eq(['asked' => 1, 'revoked' => 0, 'failed' => 1], SessionRevalidator::run(fn() => [$auth, $fake], $later + 601), 'an outage takes nothing away');
eq(1, count(SessionRegistry::listActive()), 'the session is still there');
truthy(str_contains(implode("\n", $events), 'event=revalidation_failed provider=kc sessions=1'), 'and the failure is in the audit log');
eq(['asked' => 1, 'revoked' => 0, 'failed' => 1], SessionRevalidator::run(fn() => [$auth, $fake], $later + 602), 'and it is asked again on the next sweep');

$fake = new FakeRefresher(fn() => throw new OidcErrorResponse('refused', 'invalid_client'));
eq(1, SessionRevalidator::run(fn() => [$auth, $fake], $later + 1300)['failed'], 'the firewall\'s own client being refused is a failure, not a revocation');

// The token endpoint answered and userinfo did not: the groups are unknown, not gone.
$unknown = refreshId('sub-alice', []);
$unknown->groupsUnknown = true;
$fake = new FakeRefresher(fn() => ['refresh_token' => 'rt-rotated', 'identity' => $unknown]);
eq(['asked' => 1, 'revoked' => 0, 'failed' => 1], SessionRevalidator::run(fn() => [$auth, $fake], $later + 1300), 'groups the IdP could not give end nothing');
eq('rt-rotated', array_values(SessionRegistry::refreshable())[0]['refresh']['token'] ?? '', 'the rotated token is kept all the same');
eq(1, SessionRevalidator::run(fn() => [$auth, $fake], $later + 1301)['failed'], 'and it is asked again on the next sweep');

// No ID token and no userinfo answer: a renewed token alone does not vouch for anybody.
$events = [];
$fake = new FakeRefresher(fn() => ['refresh_token' => 'rt-again', 'identity' => null, 'error' => 'no userinfo']);
eq(['asked' => 1, 'revoked' => 0, 'failed' => 1], SessionRevalidator::run(fn() => [$auth, $fake], $later + 1302), 'an identity the IdP should have given is a failure');
truthy(str_contains(implode("\n", $events), 'event=revalidation_failed provider=kc'), 'in the audit log');
eq('rt-again', array_values(SessionRegistry::refreshable())[0]['refresh']['token'] ?? '', 'with the rotated token kept');
eq(1, SessionRevalidator::run(fn() => [$auth, $fake], $later + 1303)['failed'], 'and asked again on the next sweep');

SessionRegistry::destroyAll();
foreach (['alice', 'bob', 'carol'] as $user) {
    grantWithRefresh($user);
}
$events = [];
$ticks = 0.0;
$hanging = new FakeRefresher(function () use (&$ticks) {
    $ticks += 8;
    throw new RuntimeException('timed out');
});
$clock = function () use (&$ticks) {
    return $ticks;
};
eq(['asked' => 1, 'revoked' => 0, 'failed' => 3], SessionRevalidator::run(fn() => [$auth, $hanging], $later, $clock), 'an IdP that hangs is asked once in a run, not once per session');
truthy(str_contains(implode("\n", $events), 'provider=kc sessions=3'), 'and every session it left unanswered is counted');
eq(3, count(SessionRegistry::listActive()), 'none of them ended');
$quick = new FakeRefresher(fn() => throw new RuntimeException('HTTP 503'));
eq(3, SessionRevalidator::run(fn() => [$auth, $quick], $later, $clock)['asked'], 'a quick failure costs nothing: the others are still asked');

$cases = [
    'idp_revoked' => fn() => throw new OidcErrorResponse('refused', 'invalid_grant'),
    'idp_access_lost' => fn() => ['refresh_token' => 'rt3', 'identity' => refreshId('sub-alice', ['guests'])],
    'idp_subject_changed' => fn() => ['refresh_token' => 'rt3', 'identity' => refreshId('sub-mallory', ['staff'])],
];
foreach ($cases as $cause => $answer) {
    SessionRegistry::destroyAll();
    grantWithRefresh('alice');
    $events = [];
    \OPNsense\Core\Backend::$calls = [];
    eq(1, SessionRevalidator::run(fn() => [$auth, new FakeRefresher($answer)], $later)['revoked'], "{$cause}: the access is revoked");
    eq([], SessionRegistry::listActive(), "{$cause}: and its record gone");
    truthy(str_contains(implode("\n", $events), "cause={$cause}"), "{$cause}: named in the audit log");
    eq('captiveportal disconnect', \OPNsense\Core\Backend::$calls[0][0] ?? null, "{$cause}: the portal client is dropped");
}

SessionRegistry::destroyAll();
grantWithRefresh('alice');
$fake = new FakeRefresher(fn() => ['refresh_token' => 'rt9', 'identity' => null]);
eq(0, SessionRevalidator::run(fn() => [$auth, $fake], $later)['revoked'], 'a renewal without an identity keeps the session');
eq(0, SessionRevalidator::run(fn() => null, $later + 9999)['asked'], 'a provider that does not revalidate is never asked');
SessionRegistry::destroyAll();
AuditLog::$sink = null;
