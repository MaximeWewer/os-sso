<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The SSO servers through the API: the fields and validators are the ones the server
 * type declares, defaults apply as on the page, secrets never come back out, a server
 * cannot be renamed or retyped, one still in use is not deleted, and each change is an
 * audit event naming who made it.
 */

use OPNsense\SSO\AuditLog;
use OPNsense\SSO\ProviderAdmin;

/** config.xml with the given authservers (and optional extra XML under <OPNsense>). */
function adminTree(array $servers, string $extra = ''): SimpleXMLElement
{
    $root = new SimpleXMLElement('<opnsense><system/><OPNsense>' . $extra . '</OPNsense></opnsense>');
    foreach ($servers as $server) {
        $node = $root->system->addChild('authserver');
        foreach ($server as $key => $value) {
            $node->addChild($key, htmlspecialchars($value, ENT_XML1));
        }
    }
    \OPNsense\Core\Config::useTree($root);
    return $root;
}

$admin = new ProviderAdmin();

T::group('ProviderAdmin: reading');

adminTree([
    ['type' => 'oidc', 'name' => 'kc', 'sso_issuer' => 'https://kc.example/realms/x', 'sso_client_id' => 'fw',
     'sso_client_secret' => 's3cret', 'sso_services' => 'webgui'],
    ['type' => 'ldap', 'name' => 'ad'],
]);
eq([['name' => 'kc', 'type' => 'oidc', 'services' => 'webgui']], $admin->search(), 'only SSO servers are listed');
$kc = $admin->get('kc');
eq('https://kc.example/realms/x', $kc['sso_issuer'] ?? null, 'a server reads with its fields');
eq(ProviderAdmin::MASK, $kc['sso_client_secret'] ?? null, 'a secret is masked');
eq('', $kc['sso_private_key'] ?? null, 'an empty secret reads as empty, so a reader can tell it is unset');
falsy(array_key_exists('sso_oidc_preset', $kc), 'the preset picker is not a setting');
falsy(array_key_exists('__sso_oidc_script', $kc), 'nor the page\'s script carrier');
eq(null, $admin->get('ad'), 'a core server is not ours to read');
eq(null, $admin->get('nope'), 'nor is one that does not exist');

$schema = $admin->schema('saml');
eq('boolean', $schema['sso_force_authn']['kind'] ?? null, 'the schema tells a checkbox from a text field');
truthy($schema['sso_sp_key']['secret'] ?? false, 'and marks secrets');
falsy(str_contains($schema['sso_base_url']['help'] ?? '<', '<'), 'help is plain text');
eq(null, $admin->schema('ldap'), 'no schema for a core type');

T::group('ProviderAdmin: adding');

if (!stateDirUsable()) {
    T::skip('the group', 'needs a writable /var/db/os-sso for the config lock');
} else {
    $lines = [];
    AuditLog::$sink = function (int $priority, string $line) use (&$lines) {
        $lines[] = [$priority, $line];
    };
    $root = adminTree([['type' => 'ldap', 'name' => 'ad']]);

    $bad = $admin->add(['type' => 'oidc', 'name' => 'entra', 'sso_issuer' => 'http://insecure', 'sso_nope' => 'x'], 'root');
    eq('failed', $bad['status'], 'an invalid server is refused');
    truthy(isset($bad['validations']['sso_issuer']), 'naming the field its own validator refused');
    truthy(isset($bad['validations']['sso_base_url']), 'and a required field left out');
    truthy(isset($bad['validations']['sso_nope']), 'and a field the type does not have');
    eq(0, \OPNsense\Core\Config::$saves, 'nothing is written');

    eq('failed', $admin->add(['type' => 'ldap', 'name' => 'x'], 'root')['status'], 'a core type cannot be added here');
    eq('failed', $admin->add(['type' => 'oidc', 'name' => 'ad'], 'root')['status'], 'nor a name another server has');
    eq('failed', $admin->add(['type' => 'oidc', 'name' => 'Local Database'], 'root')['status'], 'nor core\'s own');
    eq('failed', $admin->add(['type' => 'oidc', 'name' => 'a/b'], 'root')['status'], 'nor one core\'s pattern refuses');

    $ok = $admin->add([
        'type' => 'oidc',
        'name' => 'entra',
        'sso_issuer' => 'https://login.example/tenant/v2.0',
        'sso_client_id' => 'fw',
        'sso_client_secret' => 'top',
        'sso_base_url' => 'https://fw.example',
        'sso_required_groups' => ['vpn', 'admins'],
        'sso_form_post' => true,
    ], 'ansible');
    eq(['status' => 'ok'], $ok, 'a valid server is added');
    $entra = $admin->get('entra');
    eq('1', $entra['sso_use_pkce'] ?? null, 'a default the page pre-fills applies');
    eq('1', $entra['sso_strict_binding'] ?? null, 'strict binding included, as for a server added on the page');
    eq('1', $entra['sso_form_post'] ?? null, 'a boolean is stored the way the page stores a ticked box');
    eq('vpn,admins', $entra['sso_required_groups'] ?? null, 'a list is stored comma separated');
    eq('top', (string)$root->system->authserver[1]->sso_client_secret, 'the secret is stored as sent');
    truthy((string)$root->system->authserver[1]->refid !== '', 'with a refid, like the page gives one');
    truthy(str_contains($lines[0][1] ?? '', 'event=provider_added provider=entra type=oidc by=ansible'), 'and the audit log says who added it');

    T::group('ProviderAdmin: changing');

    $saves = \OPNsense\Core\Config::$saves;
    eq(['status' => 'ok', 'changed' => false], $admin->set('entra', ['sso_client_secret' => ProviderAdmin::MASK], 'ansible'), 'the mask sent back keeps the secret');
    eq('top', (string)$root->system->authserver[1]->sso_client_secret, 'unchanged');
    eq($saves, \OPNsense\Core\Config::$saves, 'and an unchanged server is not saved');

    eq(['status' => 'ok', 'changed' => true], $admin->set('entra', ['sso_form_post' => false, 'sso_scopes' => 'openid,email'], 'ansible'), 'only the fields sent change');
    $entra = $admin->get('entra');
    eq('', $entra['sso_form_post'], 'a box is cleared');
    eq('openid,email', $entra['sso_scopes'], 'a text field is replaced');
    eq('https://login.example/tenant/v2.0', $entra['sso_issuer'], 'what was not sent stays');
    truthy(str_contains(end($lines)[1], 'event=provider_changed provider=entra fields="sso_scopes,sso_form_post" by=ansible'), 'the audit log names the fields');

    eq('failed', $admin->set('entra', ['sso_issuer' => 'nope'], 'x')['status'], 'a change is validated like an addition');
    eq('failed', $admin->set('entra', ['name' => 'other'], 'x')['status'], 'a server cannot be renamed');
    eq('failed', $admin->set('entra', ['type' => 'saml'], 'x')['status'], 'nor change type');
    eq(null, $admin->set('ad', ['sso_issuer' => 'https://x.example'], 'x'), 'a core server cannot be changed here');

    T::group('ProviderAdmin: deleting');

    adminTree(
        [['type' => 'oidc', 'name' => 'kc'], ['type' => 'saml', 'name' => 'used'], ['type' => 'ldap', 'name' => 'ad']],
        '<SSO><settings><vpn><profiles><profile><name>staff</name><provider>used</provider></profile></profiles></vpn></settings></SSO>'
        . '<captiveportal><zones><zone><description>guests</description><authservers>ad,kc</authservers></zone></zones></captiveportal>'
    );
    $refused = $admin->delete('used', 'x');
    eq('failed', $refused['status'] ?? null, 'a server a VPN profile uses is not deleted');
    truthy(str_contains($refused['message'] ?? '', 'staff'), 'and the message names the profile');
    eq('failed', $admin->delete('kc', 'x')['status'] ?? null, 'nor one a portal zone uses');
    \OPNsense\Core\Config::getInstance()->object()->OPNsense->captiveportal->zones->zone->authservers = 'ad';
    eq(['status' => 'ok'], $admin->delete('kc', 'x'), 'once nothing uses it, it goes');
    eq(['used', 'ad'], array_map(fn($s) => (string)$s->name, iterator_to_array(\OPNsense\Core\Config::getInstance()->object()->system->authserver, false)), 'and only it');
    eq(null, $admin->delete('ad', 'x'), 'a core server cannot be deleted here');

    AuditLog::$sink = null;
}
