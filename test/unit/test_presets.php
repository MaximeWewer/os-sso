<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Presets only ever fill form fields that exist, and the form they ride on is the one
 * core renders.
 */

use OPNsense\SSO\Presets;

T::group('Presets: every value lands on a real field');

foreach (['oidc' => [Presets::OIDC, new \OPNsense\Auth\SsoOidc()], 'saml' => [Presets::SAML, new \OPNsense\Auth\SsoSaml()]] as $type => [$presets, $server]) {
    $fields = $server->getConfigurationOptions();
    truthy(isset($fields['sso_' . $type . '_preset']), "the {$type} form offers a preset");
    eq('dropdown', $fields['sso_' . $type . '_preset']['type'] ?? '', 'as a dropdown core renders');
    foreach ($presets as $name => $preset) {
        $unknown = array_diff(array_keys($preset['fields']), array_keys($fields));
        eq([], array_values($unknown), "{$type} preset {$name} fills only fields the form has");
    }
    $help = $fields['sso_' . $type . '_preset']['help'];
    eq(1, substr_count($help, '</script>'), 'and nothing in the data closes it early');
}

T::group('Presets: a placeholder left in is refused on save');

$oidc = (new \OPNsense\Auth\SsoOidc())->getConfigurationOptions();
$saml = (new \OPNsense\Auth\SsoSaml())->getConfigurationOptions();
truthy($oidc['sso_issuer']['validate'](Presets::OIDC['keycloak']['fields']['sso_issuer']) !== [], 'an issuer with <realm> left in');
eq([], $oidc['sso_issuer']['validate']('https://kc.example.org/realms/corp'), 'and accepted once filled');
foreach (Presets::SAML as $name => $preset) {
    foreach (['sso_idp_metadata_url', 'sso_idp_entity_id', 'sso_idp_sso_url'] as $field) {
        if (isset($preset['fields'][$field])) {
            truthy($saml[$field]['validate']($preset['fields'][$field]) !== [], "SAML {$name}: {$field} as the preset leaves it");
        }
    }
}

T::group('JWT server: trusted proxies may stay empty for an exchange-only server');

$jwt = (new \OPNsense\Auth\SsoJwt())->getConfigurationOptions();
truthy($jwt['sso_jwt_trusted_proxies']['validate']('') !== [], 'required for forward-auth');
$_POST['sso_api_exchange'] = 'on';
eq([], $jwt['sso_jwt_trusted_proxies']['validate'](''), 'not when the server does the API token exchange');
unset($_POST['sso_api_exchange']);
eq([], $jwt['sso_jwt_trusted_proxies']['validate']('', ['sso_api_exchange' => '1']), 'nor when the servers API says so');
truthy($jwt['sso_jwt_trusted_proxies']['validate']('', ['sso_api_exchange' => '']) !== [], 'still required over the API without it');
