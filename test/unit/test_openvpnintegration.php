<?php

declare(strict_types=1);

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use OPNsense\SSO\OpenVpnIntegration;

const VPN_UUID_A = '11111111-1111-4111-8111-111111111111';
const VPN_UUID_B = '22222222-2222-4222-8222-222222222222';


/**
 * @param array<int, array<string, string>> $profiles
 * @param array<int, array<string, string>> $instances
 */
function vpnTree(array $profiles, array $instances): SimpleXMLElement
{
	$xml = '<opnsense><OPNsense><SSO><settings><vpn><profiles/></vpn></settings></SSO>'
		. '<OpenVPN><Instances/></OpenVPN></OPNsense></opnsense>';
	$root = new SimpleXMLElement($xml);
	foreach ($profiles as $profile) {
		$node = $root->OPNsense->SSO->settings->vpn->profiles->addChild('profile');
		foreach ($profile as $key => $value) {
			$node->addChild($key, htmlspecialchars($value, ENT_XML1));
		}
	}
	foreach ($instances as $instance) {
		$node = $root->OPNsense->OpenVPN->Instances->addChild('Instance');
		$node->addAttribute('uuid', $instance['uuid']);
		foreach (array_diff_key($instance, ['uuid' => true]) as $key => $value) {
			$node->addChild($key, htmlspecialchars($value, ENT_XML1));
		}
	}

	return $root;
}


/** @return string[] */
function vpnFlags(SimpleXMLElement $root, string $uuid): array
{
	foreach ($root->OPNsense->OpenVPN->Instances->Instance as $instance) {
		if ((string)$instance->attributes()['uuid'] === $uuid) {
			$value = trim((string)($instance->various_flags ?? ''));
			return $value === '' ? [] : explode(',', $value);
		}
	}

	return [];
}


function vpnProfile(string $name, string $uuid = VPN_UUID_A, string $enabled = '1'): array
{
	return ['enabled' => $enabled, 'name' => $name, 'openvpn_instance' => $uuid];
}


function vpnInstance(
	string $uuid,
	string $flags = 'float',
	string $authmode = '',
	string $enabled = '1',
	string $role = 'server',
): array {
	return [
		'uuid' => $uuid,
		'enabled' => $enabled,
		'role' => $role,
		'authmode' => $authmode,
		'various_flags' => $flags,
	];
}


T::group('OpenVpnIntegration: managed directives');

$tree = vpnTree([vpnProfile('staff')], [vpnInstance(VPN_UUID_A)]);
$result = OpenVpnIntegration::reconcile($tree);
truthy($result['changed'], 'the first reconciliation changes config.xml');
eq(
	[
		'float',
		'auth-user-pass-verify "' . OpenVpnIntegration::HOOK . ' staff" via-file',
		'auth-user-pass-optional',
	],
	vpnFlags($tree, VPN_UUID_A),
	'it preserves native flags and appends the two managed directives',
);
eq('staff', $result['instances'][VPN_UUID_A]['profile'], 'the result names the managed profile');
eq([], $result['errors'], 'a valid selection has no reconciliation errors');

$second = OpenVpnIntegration::reconcile($tree);
falsy($second['changed'], 'reconciliation is idempotent');
eq(3, count(vpnFlags($tree, VPN_UUID_A)), 'it never duplicates directives');

$tree = vpnTree(
	[vpnProfile('staff', VPN_UUID_A . ',' . VPN_UUID_B)],
	[vpnInstance(VPN_UUID_A), vpnInstance(VPN_UUID_B, 'client-to-client')],
);
$result = OpenVpnIntegration::reconcile($tree);
eq('staff', $result['instances'][VPN_UUID_A]['profile'], 'the first selected instance uses the shared profile');
eq('staff', $result['instances'][VPN_UUID_B]['profile'], 'the second selected instance uses the shared profile');
eq(3, count(vpnFlags($tree, VPN_UUID_A)), 'the first selected instance receives the managed directives');
eq(3, count(vpnFlags($tree, VPN_UUID_B)), 'the second selected instance receives the managed directives');

T::group('OpenVpnIntegration: strict User/CN matching follows the instance');

$tree = vpnTree([vpnProfile('staff')], [vpnInstance(VPN_UUID_A) + ['strictusercn' => '2']]);
OpenVpnIntegration::reconcile($tree);
eq(
	'auth-user-pass-verify "' . OpenVpnIntegration::HOOK . ' staff strict-cn=2" via-file',
	vpnFlags($tree, VPN_UUID_A)[1],
	'the hook is told, since it replaces the verifier core enforces it in',
);
falsy(OpenVpnIntegration::reconcile($tree)['changed'], 'and the directive is recognised as ours');
$tree->OPNsense->OpenVPN->Instances->Instance->strictusercn = '0';
OpenVpnIntegration::reconcile($tree);
eq(
	['float', 'auth-user-pass-verify "' . OpenVpnIntegration::HOOK . ' staff" via-file', 'auth-user-pass-optional'],
	vpnFlags($tree, VPN_UUID_A),
	'turning it off replaces the directive rather than adding one',
);

T::group('OpenVpnIntegration: moving and disabling profiles');

$owned = 'auth-user-pass-verify "' . OpenVpnIntegration::HOOK . ' staff" via-file,auth-user-pass-optional';
$tree = vpnTree(
	[vpnProfile('staff', VPN_UUID_B)],
	[vpnInstance(VPN_UUID_A, "float,{$owned}"), vpnInstance(VPN_UUID_B, 'client-to-client')],
);
$result = OpenVpnIntegration::reconcile($tree);
eq(3, count(vpnFlags($tree, VPN_UUID_A)), 'moving a profile leaves its old instance refusing logins, not open to a certificate alone');
eq([VPN_UUID_A], $result['held'], 'and says so');
eq(
	[
		'client-to-client',
		'auth-user-pass-verify "' . OpenVpnIntegration::HOOK . ' staff" via-file',
		'auth-user-pass-optional',
	],
	vpnFlags($tree, VPN_UUID_B),
	'and adds them to the new instance',
);

$tree = vpnTree([vpnProfile('staff', VPN_UUID_A, '0')], [vpnInstance(VPN_UUID_A, $owned)]);
$result = OpenVpnIntegration::reconcile($tree);
eq($owned, implode(',', vpnFlags($tree, VPN_UUID_A)), 'disabling a profile keeps the hook, which then refuses');
falsy($result['changed'], 'with nothing to save');
eq([], $result['instances'], 'a disabled profile is absent from the managed instance list');
eq([VPN_UUID_A], $result['held'], 'and its instance is reported as held');

$tree = vpnTree([], [vpnInstance(VPN_UUID_A, "float,{$owned}")]);
eq([VPN_UUID_A], OpenVpnIntegration::reconcile($tree)['held'], 'so is one whose profile was deleted');

$tree = vpnTree([], [vpnInstance(VPN_UUID_A, "float,{$owned}", 'Local Database')]);
$result = OpenVpnIntegration::reconcile($tree);
eq(['float'], vpnFlags($tree, VPN_UUID_A), 'once core authenticates the instance, the directives go');
eq([], $result['held'], 'and nothing is held');

$tree = vpnTree([vpnProfile('contractors')], [vpnInstance(VPN_UUID_A, $owned)]);
$result = OpenVpnIntegration::reconcile($tree);
truthy(str_contains(vpnFlags($tree, VPN_UUID_A)[0], ' contractors"'), 'another profile takes a held instance over');
eq([], $result['held'], 'which is then managed again');

$tree = vpnTree([vpnProfile('draft', VPN_UUID_A, '0')], [vpnInstance(VPN_UUID_A)]);
$result = OpenVpnIntegration::reconcile($tree);
eq([['float'], []], [vpnFlags($tree, VPN_UUID_A), $result['held']], 'a profile never applied touches nothing');

T::group('OpenVpnIntegration: refusing ambiguous or unsafe ownership');

$tree = vpnTree(
	[vpnProfile('staff'), vpnProfile('contractors')],
	[vpnInstance(VPN_UUID_A)],
);
$result = OpenVpnIntegration::reconcile($tree);
truthy(
	str_contains(implode('\n', $result['errors']), 'selected by both'),
	'one OpenVPN instance cannot belong to two enabled profiles',
);
eq(['float'], vpnFlags($tree, VPN_UUID_A), 'an ambiguous instance is left untouched');

$tree = vpnTree(
	[
		vpnProfile('staff', VPN_UUID_A . ',' . VPN_UUID_B),
		vpnProfile('contractors', VPN_UUID_B),
	],
	[vpnInstance(VPN_UUID_A), vpnInstance(VPN_UUID_B)],
);
$result = OpenVpnIntegration::reconcile($tree);
truthy(
	str_contains(implode('\n', $result['errors']), 'selected by both'),
	'an instance in a multi-selection cannot belong to a second enabled profile',
);
eq(3, count(vpnFlags($tree, VPN_UUID_A)), 'the independent valid instance is still reconciled');
eq(['float'], vpnFlags($tree, VPN_UUID_B), 'only the ambiguous instance is skipped');

$tree = vpnTree([vpnProfile('staff')], [vpnInstance(VPN_UUID_A, 'float', 'Local Database')]);
$result = OpenVpnIntegration::reconcile($tree);
truthy(
	str_contains(implode('\n', $result['errors']), 'already has Authentication configured'),
	'core password authentication cannot run alongside web-auth',
);

$tree = vpnTree([vpnProfile('staff')], [vpnInstance(VPN_UUID_A, 'float', '', '0')]);
$result = OpenVpnIntegration::reconcile($tree);
truthy(
	str_contains(implode('\n', $result['errors']), 'is disabled'),
	'a disabled instance cannot be managed',
);

$tree = vpnTree(
	[vpnProfile('staff'), vpnProfile('contractors', VPN_UUID_B)],
	[vpnInstance(VPN_UUID_A, 'float', '', '0'), vpnInstance(VPN_UUID_B)],
);
$result = OpenVpnIntegration::reconcile($tree);
truthy(str_contains(implode('\n', $result['errors']), 'is disabled'), 'the disabled instance is reported');
eq(['float'], vpnFlags($tree, VPN_UUID_A), 'the disabled instance is left untouched');
eq(3, count(vpnFlags($tree, VPN_UUID_B)), 'a disabled instance does not block another profile');

$tree = vpnTree([vpnProfile('staff')], [vpnInstance(VPN_UUID_A, 'float', '', '1', 'client')]);
$result = OpenVpnIntegration::reconcile($tree);
truthy(
	str_contains(implode('\n', $result['errors']), 'is not a server'),
	'an OpenVPN client instance cannot be managed',
);

$tree = vpnTree([vpnProfile('staff', VPN_UUID_B)], [vpnInstance(VPN_UUID_A)]);
$result = OpenVpnIntegration::reconcile($tree);
truthy(
	str_contains(implode('\n', $result['errors']), 'does not exist'),
	'a missing selected instance is refused',
);

T::group('OpenVpnIntegration: backwards compatible manual profiles');

$tree = vpnTree([vpnProfile('legacy', '')], [vpnInstance(VPN_UUID_A, 'float')]);
$result = OpenVpnIntegration::reconcile($tree);
falsy($result['changed'], 'a legacy profile without an instance keeps manual wiring untouched');
eq([], $result['instances'], 'a legacy manual profile is not guarded as managed');

T::group('OpenVPN hook: pending logins outlive the shortest profile');

// Every profile shares the hook's state directory, so the sweep has to wait for the
// longest timeout the GUI allows, whichever profile happens to run it.
$hook = (string)file_get_contents(__DIR__ . '/../../src/opnsense/scripts/OPNsense/SSO/auth-user-pass-verify.sh');
$model = (string)file_get_contents(__DIR__ . '/../../src/opnsense/mvc/app/models/OPNsense/SSO/Settings.xml');
preg_match('/^SWEEP_AFTER=(\d+)$/m', $hook, $sweep);
preg_match('#<timeout type="IntegerField">.*?<MaximumValue>(\d+)</MaximumValue>#s', $model, $max);
truthy(isset($sweep[1], $max[1]) && (int)$sweep[1] >= (int)$max[1], 'the sweep waits at least the longest timeout a profile may set');
falsy(str_contains($hook, '-mmin "+$((TIMEOUT'), 'and not the current profile\'s');
