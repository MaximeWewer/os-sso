{#
 # Copyright (C) 2026 Maxime Wewer
 # SPDX-License-Identifier: BSD-2-Clause
 #}

<script>
    'use strict';

    $(document).ready(function () {
        $('#grid-profiles').UIBootgrid({
            search: '/api/sso/settings/searchProfile',
            get: '/api/sso/settings/getProfile/',
            set: '/api/sso/settings/setProfile/',
            add: '/api/sso/settings/addProfile/',
            del: '/api/sso/settings/delProfile/',
            toggle: '/api/sso/settings/toggleProfile/'
        });

        // Saving a row only stores it. Apply renders vpn.conf, installs the managed
        // directives and reconfigures OpenVPN when those directives changed.
        $('#apply').click(function () {
            var $button = $(this).prop('disabled', true);
            ajaxCall('/api/sso/settings/reconfigure', {}, function (data) {
                $button.prop('disabled', false);
                $('#apply-result').text(data && data.status === 'ok'
                    ? {{ lang._("Applied: OpenVPN web authentication is enforced.")|json_encode }}
                    : {{ lang._("Applying OpenVPN web authentication failed - see the system log.")|json_encode }});
                $('#held-instances').toggle(!!(data && data.held > 0));
            });
        });
    });
</script>

<div class="content-box">
    <div style="padding: 1em;">
        <p class="text-muted">
            {{ lang._('Select one or more OpenVPN server instances per profile. Apply installs the deferred web-auth hook, reconfigures every selected instance and keeps the authentication requirement in place after later OpenVPN edits or restarts.') }}
            {{ lang._('Profiles without selected instances retain the legacy manual wiring.') }}
        </p>
    </div>

    <div id="ProfileChangeMessage" class="alert alert-info" style="display: none; margin: 0 1em;" role="alert">
        {{ lang._('After changing settings, please remember to apply them with the button below') }}
    </div>

    <table id="grid-profiles" class="table table-condensed table-hover table-striped"
           data-editDialog="DialogProfile" data-editAlert="ProfileChangeMessage">
        <thead>
            <tr>
                <th data-column-id="enabled" data-width="6em" data-type="string" data-formatter="rowtoggle">{{ lang._('Enabled') }}</th>
                <th data-column-id="name" data-type="string" data-identifier="true">{{ lang._('Profile') }}</th>
                <th data-column-id="protocol" data-type="string">{{ lang._('Protocol') }}</th>
                <th data-column-id="provider" data-type="string">{{ lang._('Authentication server') }}</th>
                <th data-column-id="host" data-type="string">{{ lang._('Host') }}</th>
                <th data-column-id="timeout" data-type="string">{{ lang._('Timeout') }}</th>
                <th data-column-id="commands" data-width="7em" data-formatter="commands" data-sortable="false">{{ lang._('Commands') }}</th>
            </tr>
        </thead>
        <tbody></tbody>
        <tfoot>
            <tr>
                <td colspan="6"></td>
                <td>
                    <button data-action="add" type="button" class="btn btn-xs btn-primary">
                        <span class="fa fa-plus"></span>
                    </button>
                </td>
            </tr>
        </tfoot>
    </table>

    <div style="padding: 1em;">
        <button class="btn btn-primary" id="apply" type="button">
            <b>{{ lang._('Apply') }}</b>
        </button>
        <span id="apply-result" class="text-muted" style="margin-left: 1em;"></span>
    </div>
    <div id="held-instances" class="alert alert-warning" style="display: none; margin: 0 1em 1em;" role="alert">
        {{ lang._('An OpenVPN instance is no longer covered by an enabled profile and refuses every login. Select it in an enabled profile, or set its Authentication under VPN - OpenVPN - Instances. Saving it there with no Authentication lets clients in on their certificate alone.') }}
    </div>
</div>

{{ partial('layout_partials/base_dialog', [
    'fields': formDialogProfile,
    'id': 'DialogProfile',
    'label': lang._('Edit web-auth profile')
]) }}
