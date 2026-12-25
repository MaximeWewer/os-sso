<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/**
 * Starting values for the common IdPs, offered on the authentication-server form.
 *
 * Picking one fills the form in the browser - only fields still empty, never one the
 * operator typed - and that is all it does: nothing is applied behind the operator's
 * back at login time, the saved server holds exactly what the form showed. URLs keep a
 * <placeholder> for the parts only the operator knows (host, realm, tenant), which the
 * URL checks refuse until it is replaced.
 *
 * Each preset carries a note: the one thing to set up at the IdP that the firewall
 * cannot, usually how to make it send groups.
 */
final class Presets
{
    public const OIDC = [
        'keycloak' => [
            'label' => 'Keycloak',
            'fields' => [
                'sso_issuer' => 'https://<keycloak>/realms/<realm>',
                'sso_scopes' => 'openid,email,profile',
                'sso_use_pkce' => true,
                'sso_username_claim' => 'preferred_username',
                'sso_groups_claim' => 'groups',
                'sso_button_label' => 'Keycloak',
            ],
            'note' => 'Create a confidential client, and give it a "Group Membership" mapper named groups '
                . '(Full group path off), or use realm_access.roles as the groups claim for realm roles.',
        ],
        'authentik' => [
            'label' => 'Authentik',
            'fields' => [
                'sso_issuer' => 'https://<authentik>/application/o/<slug>/',
                'sso_scopes' => 'openid,email,profile',
                'sso_use_pkce' => true,
                'sso_username_claim' => 'preferred_username',
                'sso_groups_claim' => 'groups',
                'sso_button_label' => 'Authentik',
            ],
            'note' => 'Create an OAuth2/OpenID provider (confidential) and an application with slug <slug>; '
                . 'the default profile scope already carries groups.',
        ],
        'entra' => [
            'label' => 'Microsoft Entra ID',
            'fields' => [
                'sso_issuer' => 'https://login.microsoftonline.com/<tenant-id>/v2.0',
                'sso_scopes' => 'openid,email,profile',
                'sso_use_pkce' => true,
                'sso_username_claim' => 'preferred_username',
                'sso_groups_claim' => 'groups',
                'sso_graph_overage' => true,
                'sso_button_label' => 'Microsoft',
            ],
            'note' => 'Register a web app with a client secret, add the groups claim (Token configuration), '
                . 'and map its object ids under Group mapping. Group overage needs the application '
                . 'permission GroupMember.Read.All with admin consent.',
        ],
        'google' => [
            'label' => 'Google',
            'fields' => [
                'sso_issuer' => 'https://accounts.google.com',
                'sso_scopes' => 'openid,email,profile',
                'sso_use_pkce' => true,
                'sso_username_claim' => 'email',
                'sso_button_label' => 'Google',
            ],
            'note' => 'Create an OAuth client (Web application). Google sends no groups: gate access with '
                . 'Automatic user creation off and pre-created accounts, or put a directory in between.',
        ],
        'okta' => [
            'label' => 'Okta',
            'fields' => [
                'sso_issuer' => 'https://<org>.okta.com/oauth2/default',
                'sso_scopes' => 'openid,email,profile,groups',
                'sso_use_pkce' => true,
                'sso_username_claim' => 'preferred_username',
                'sso_groups_claim' => 'groups',
                'sso_button_label' => 'Okta',
            ],
            'note' => 'Create an OIDC Web App, and on the authorization server add a groups claim '
                . '(filter: matches regex .*) for the groups scope.',
        ],
    ];

    public const SAML = [
        'keycloak' => [
            'label' => 'Keycloak',
            'fields' => [
                'sso_idp_metadata_url' => 'https://<keycloak>/realms/<realm>/protocol/saml/descriptor',
                'sso_nameid_format' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified',
                'sso_groups_attribute' => 'groups',
                'sso_button_label' => 'Keycloak',
            ],
            'note' => 'Create a SAML client whose Client ID is the SP EntityID shown below, set its Name ID '
                . 'format to username, sign assertions, and add a "Group list" mapper named groups.',
        ],
        'authentik' => [
            'label' => 'Authentik',
            'fields' => [
                'sso_idp_metadata_url' => 'https://<authentik>/application/saml/<slug>/metadata/',
                'sso_username_attribute' => 'http://schemas.goauthentik.io/2021/02/saml/username',
                'sso_email_attribute' => 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
                'sso_groups_attribute' => 'http://schemas.xmlsoap.org/claims/Group',
                'sso_button_label' => 'Authentik',
            ],
            'note' => 'Create a SAML provider with a signing certificate and the default property mappings, '
                . 'and an application with slug <slug>.',
        ],
        'entra' => [
            'label' => 'Microsoft Entra ID',
            'fields' => [
                'sso_idp_metadata_url' => 'https://login.microsoftonline.com/<tenant-id>/federationmetadata/'
                    . '2007-06/federationmetadata.xml?appid=<application-id>',
                'sso_username_attribute' => 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name',
                'sso_email_attribute' => 'http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress',
                'sso_groups_attribute' => 'http://schemas.microsoft.com/ws/2008/06/identity/claims/groups',
                'sso_button_label' => 'Microsoft',
            ],
            'note' => 'Create an Enterprise application with SAML single sign-on, enter the SP EntityID and '
                . 'ACS URL below, add a group claim, and map its object ids under Group mapping.',
        ],
        'okta' => [
            'label' => 'Okta',
            'fields' => [
                'sso_idp_metadata_url' => 'https://<org>.okta.com/app/<app-id>/sso/saml/metadata',
                'sso_nameid_format' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
                'sso_groups_attribute' => 'groups',
                'sso_button_label' => 'Okta',
            ],
            'note' => 'Create a SAML 2.0 app with the SP EntityID and ACS URL below, and a group attribute '
                . 'statement named groups (filter: matches regex .*).',
        ],
        'google' => [
            'label' => 'Google Workspace',
            'fields' => [
                'sso_idp_entity_id' => 'https://accounts.google.com/o/saml2?idpid=<idp-id>',
                'sso_idp_sso_url' => 'https://accounts.google.com/o/saml2/idp?idpid=<idp-id>',
                'sso_nameid_format' => 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
                'sso_button_label' => 'Google',
            ],
            'note' => 'Add a custom SAML app, paste its certificate under IdP certificate (Google publishes '
                . 'no metadata URL), and add a group membership attribute named groups if you gate on groups.',
        ],
    ];

    /** Whether a value still holds a preset's <placeholder>, which no real URL or id does. */
    public static function unfilled($value): bool
    {
        return strpbrk((string)$value, '<>') !== false;
    }

    /**
     * The "Preset" dropdown for one server type, as a configuration option.
     *
     * @param string $type oidc or saml
     */
    public static function option(string $type): array
    {
        $presets = $type === 'saml' ? self::SAML : self::OIDC;
        $field = 'sso_' . $type . '_preset';
        $options = ['' => gettext('None')];
        $data = [];
        foreach ($presets as $key => $preset) {
            $options[$key] = $preset['label'];
            $data[$key] = ['fields' => $preset['fields'], 'note' => $preset['note']];
        }
        $json = json_encode($data, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
        return [
            'name' => gettext('Preset'),
            'help' => gettext('Fill the empty fields below with starting values for this IdP. Nothing is '
                . 'applied at login time: review the form, replace the &lt;placeholders&gt;, and save.')
                . self::script($type, $field, (string)$json),
            'type' => 'dropdown',
            'options' => $options,
            'default' => '',
        ];
    }

    /**
     * Fills the form when a preset is picked. Only fields still empty, or filled by an
     * earlier pick, so a value the operator typed is never replaced; a checkbox is only
     * ever ticked, never cleared.
     */
    private static function script(string $type, string $field, string $json): string
    {
        return <<<JS
<script>
$(function () {
    var presets = {$json};
    var \$rows = $('tr.auth_{$type}');
    var \$select = \$rows.find('select[name="{$field}"]');
    var \$note = $('<div class="text-muted" style="margin-top: 0.4em; max-width: 40em;"></div>');
    \$select.closest('td').append(\$note);
    \$select.on('change', function () {
        var preset = presets[$(this).val()];
        \$note.text(preset ? preset.note : '');
        if (!preset) {
            return;
        }
        $.each(preset.fields, function (name, value) {
            var \$input = \$rows.find('[name="' + name + '"]');
            if (\$input.is(':checkbox')) {
                if (value) {
                    \$input.prop('checked', true);
                }
            } else if (\$input.is('select')) {
                \$input.val(value).selectpicker('refresh');
            } else if ($.trim(\$input.val()) === '' || \$input.data('ssoPreset')) {
                \$input.val(value).data('ssoPreset', true);
            }
        });
    });
});
</script>
JS;
    }
}
