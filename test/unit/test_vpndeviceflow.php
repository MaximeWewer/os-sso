<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * OpenVPN for a client with no browser: a device code shown through CR_TEXT, and a
 * poller that delivers the verdict once the user answered at the IdP.
 */

use OPNsense\SSO\AuditLog;
use OPNsense\SSO\NormalizedIdentity;
use OPNsense\SSO\Protocol\OidcErrorResponse;
use OPNsense\SSO\VpnDeviceFlow;

final class FakeDeviceIdp
{
    public array $answers = [];
    public int $polled = 0;
    public int $started = 0;
    public int $budget = 0;
    /** @var ?callable what asking for a code does instead of answering */
    public $failing = null;

    public function limitTotalTime(int $seconds): void
    {
        $this->budget = $seconds;
    }

    public function startDeviceAuthorization(): array
    {
        $this->started++;
        if ($this->failing !== null) {
            ($this->failing)();
        }
        return [
            'device_code' => 'dc-1', 'user_code' => 'WDJB-MJHT', 'verification_uri' => 'https://idp.test/device',
            'verification_uri_complete' => 'https://idp.test/device?user_code=WDJB-MJHT', 'expires_in' => 600, 'interval' => 5,
        ];
    }

    public function pollDeviceAuthorization(string $code): array
    {
        $this->polled++;
        $next = array_shift($this->answers) ?? ['status' => 'authorization_pending', 'identity' => null];
        if ($next instanceof Throwable) {
            throw $next;
        }
        return $next;
    }
}

$dir = sys_get_temp_dir() . '/os-sso-device-' . getmypid();
@mkdir($dir, 0700);
$sid = 'abc123';
$session = fn() => file_put_contents("$dir/$sid", "/tmp/control\n198.51.100.4\nalice\nmain\nsum\n\n");
$clock = 1000;
$slept = [];
$granted = [];
$denied = [];
$idp = new FakeDeviceIdp();
$flow = new VpnDeviceFlow(
    $dir,
    fn() => $idp,
    function ($s, $p, $id, $ip) use (&$granted) {
        if ($id->subject === 'mallory') {
            throw new RuntimeException("SSO: 'mallory' is in none of the groups required by this provider");
        }
        $granted[] = [$s, $p, $id->subject, $ip];
    },
    function ($s, $ip) use (&$denied) {
        $denied[] = [$s, $ip];
    },
    function (int $seconds) use (&$clock, &$slept) {
        $slept[] = $seconds;
        $clock += $seconds;
    },
    function () use (&$clock) {
        return $clock;
    }
);
$lines = [];
AuditLog::$sink = function (int $priority, string $line) use (&$lines) {
    $lines[] = $line;
};
$identity = function (string $sub): NormalizedIdentity {
    $id = new NormalizedIdentity('');
    $id->subject = $sub;
    $id->username = $sub;
    return $id;
};

T::group('VPN device flow: what the client is shown');

throws(fn() => $flow->start($sid, 'kc', 180), 'unknown VPN session', 'no session the hook wrote, no device code');
$session();
$text = $flow->start($sid, 'kc', 180);
truthy(str_contains($text, 'https://idp.test/device?user_code=WDJB-MJHT') && str_contains($text, 'WDJB-MJHT'), 'the page and the code');
falsy(str_contains($text, "\n"), 'on one line, for CR_TEXT');
$state = json_decode(file_get_contents("$dir/device-$sid.json"), true);
eq(1180, $state['expires_at'], 'it lasts no longer than OpenVPN waits');
eq('600', substr(sprintf('%o', fileperms("$dir/device-$sid.json")), -3), 'its state is private');

T::group('VPN device flow: the answer decides');

$idp->answers = [
    ['status' => 'authorization_pending', 'identity' => null],
    ['status' => 'slow_down', 'identity' => null],
    ['status' => 'ok', 'identity' => $identity('alice')],
];
truthy($flow->poll($sid), 'approved: the tunnel comes up');
eq([[$sid, 'kc', 'alice', '198.51.100.4']], $granted, 'through the same grant as a web login, from the client\'s address');
eq([5, 5, 10], $slept, 'polled every interval, slower after slow_down');
falsy(is_file("$dir/device-$sid.json"), 'its state is gone');

$session();
$flow->start($sid, 'kc', 180);
$idp->answers = [new OidcErrorResponse('denied', 'access_denied')];
falsy($flow->poll($sid), 'refused at the IdP');
eq([[$sid, '198.51.100.4']], $denied, 'the tunnel is refused at once, not left to time out');
truthy(str_contains(implode("\n", $lines), 'protocol=oidc-device provider=kc reason="device authorization access_denied"'), 'and the audit log says why');

$session();
$flow->start($sid, 'kc', 180);
$denied = [];
$idp->answers = [['status' => 'ok', 'identity' => $identity('mallory')]];
falsy($flow->poll($sid), 'approved at the IdP but refused here (required groups)');
eq(1, count($denied), 'refused');

$session();
$flow->start($sid, 'kc', 30);
$denied = [];
$idp->answers = [];
falsy($flow->poll($sid), 'never answered');
eq(1, count($denied), 'refused when its time is up');

$session();
$flow->start($sid, 'kc', 180);
unlink("$dir/$sid");
$denied = [];
falsy($flow->poll($sid), 'a session OpenVPN gave up on (swept)');
eq([], $denied, 'has nothing left to answer');

T::group('VPN device flow: an IdP that hangs does not hold OpenVPN');

$session();
$idp->started = 0;
$idp->failing = function () {
    throw new RuntimeException('connection refused');
};
throws(fn() => $flow->start($sid, 'kc', 180), 'connection refused', 'a quick failure');
throws(fn() => $flow->start($sid, 'kc', 180), 'connection refused', 'is tried again by the next client');
eq([2, 3], [$idp->started, $idp->budget], 'each with 3 seconds in all');
$idp->failing = function () use (&$clock) {
    $clock += 3;
    throw new RuntimeException('timed out');
};
throws(fn() => $flow->start($sid, 'kc', 180), 'timed out', 'one that used up its time');
throws(fn() => $flow->start($sid, 'kc', 180), 'not asking it again', 'is not waited for again');
eq(3, $idp->started, 'nor even asked');
$idp->failing = null;
nothrow(fn() => $flow->start($sid, 'other', 180), 'another provider is not concerned');
$clock += 60;
nothrow(fn() => $flow->start($sid, 'kc', 180), 'and after a minute it is asked again');

AuditLog::$sink = null;
array_map('unlink', glob("$dir/*") ?: []);
rmdir($dir);
