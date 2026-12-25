<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * A VPN profile decides who authenticates a tunnel, so a change to one names its author.
 */

use OPNsense\SSO\AuditLog;
use OPNsense\SSO\Test\Tree;
use OPNsense\SSO\VpnProfileAudit;

T::group('VpnProfileAudit: every change to a profile names who made it');

$lines = [];
AuditLog::$sink = function (int $priority, string $line) use (&$lines) {
    $lines[] = $line;
};
$root = Tree::build([], []);
eq([], VpnProfileAudit::snapshot(), 'no settings yet: no profile');
$profiles = $root->addChild('OPNsense')->addChild('SSO')->addChild('settings')->addChild('vpn')->addChild('profiles');
$profile = $profiles->addChild('profile');
$profile->addAttribute('uuid', 'u1');
foreach (['enabled' => '1', 'name' => 'staff', 'provider' => 'kc', 'host' => 'fw.example'] as $name => $value) {
    $profile->addChild($name, $value);
}
$one = VpnProfileAudit::snapshot();
eq('staff', $one['u1']['name'] ?? '', 'the saved profiles are read');

VpnProfileAudit::report([], $one, 'root');
truthy(str_contains($lines[0], 'event=vpn_profile_added profile=staff enabled=yes provider=kc host=fw.example by=root'), 'added');
$profile->enabled = '0';
$profile->host = 'evil.example';
$two = VpnProfileAudit::snapshot();
VpnProfileAudit::report($one, $two, 'ops');
truthy(str_contains($lines[1], 'event=vpn_profile_changed profile=staff enabled=no provider=kc host=evil.example fields="enabled,host" by=ops'), 'changed, and what in it');
VpnProfileAudit::report($two, [], 'ops');
truthy(str_contains($lines[2], 'event=vpn_profile_deleted profile=staff'), 'deleted');
VpnProfileAudit::report($two, $two, 'ops');
eq(3, count($lines), 'and nothing when nothing changed');
AuditLog::$sink = null;
