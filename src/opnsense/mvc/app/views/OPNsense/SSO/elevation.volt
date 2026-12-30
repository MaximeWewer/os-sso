{#
 # Copyright (C) 2026 Maxime Wewer
 # SPDX-License-Identifier: BSD-2-Clause
 #}

<script>
    'use strict';

    /**
     * Step up: sign in again at the provider's step-up context (MFA) to hold its elevated
     * groups for a while. The groups belong to the account, so while elevated every
     * session of it has them; the session sweeper takes them away at the end.
     */
    $(document).ready(function () {

        function escapeHtml(value) {
            return $('<div/>').text(value === null || value === undefined ? '' : value).html()
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        }

        function reload() {
            ajaxGet('/api/sso/elevation/status', {}, function (data) {
                data = data || {};
                var now = data.now || Math.floor(Date.now() / 1000);
                var held = (data.elevations || []).map(function (e) {
                    var left = Math.max(0, Math.ceil((e.until - now) / 60));
                    return '<tr><td>' + escapeHtml(e.group) + '</td><td>'
                        + escapeHtml(new Date(e.until * 1000).toLocaleString()) + ' (' + left + ' min)</td></tr>';
                });
                $('#elevations-body').html(held.length ? held.join('')
                    : '<tr><td colspan="2" class="text-muted">' + {{ lang._("You hold no elevated group.")|json_encode }} + '</td></tr>');
                $('#elevation-drop').toggle(held.length > 0);

                var providers = (data.providers || []).map(function (p) {
                    // The API answers with & already written &amp;: escaped once more, the
                    // link lost its stepup parameter and only led back to the dashboard.
                    var url = String(p.url).replace(/&amp;/g, '&');
                    return '<tr><td>' + escapeHtml(p.name) + '</td>'
                        + '<td>' + escapeHtml(p.groups.join(', ')) + '</td>'
                        + '<td>' + escapeHtml(String(p.minutes)) + ' min</td>'
                        + '<td><a class="btn btn-primary btn-xs" href="' + escapeHtml(url) + '">'
                        + '<i class="fa fa-level-up"></i> ' + {{ lang._("Step up")|json_encode }} + '</a></td></tr>';
                });
                $('#providers-body').html(providers.length ? providers.join('')
                    : '<tr><td colspan="4" class="text-muted">' + {{ lang._("No provider has elevated groups.")|json_encode }} + '</td></tr>');
            });
        }

        $('#elevation-drop').click(function () {
            ajaxCall('/api/sso/elevation/drop', {}, function () {
                reload();
            });
        });

        reload();
    });
</script>

<div class="content-box __mb">
    <div class="table-responsive">
        <table class="table table-striped table-condensed">
            <thead>
                <tr><th colspan="2">{{ lang._('Your elevation') }}</th></tr>
                <tr><th>{{ lang._('Group') }}</th><th>{{ lang._('Ends') }}</th></tr>
            </thead>
            <tbody id="elevations-body"></tbody>
        </table>
    </div>
    <div class="__mb" style="padding: 0 10px 10px;">
        <button class="btn btn-default" id="elevation-drop" style="display: none;">
            <i class="fa fa-level-down"></i> {{ lang._('End elevation now') }}
        </button>
    </div>
</div>

<div class="content-box">
    <div class="table-responsive">
        <table class="table table-striped table-condensed">
            <thead>
                <tr><th colspan="4">{{ lang._('Step up with') }}</th></tr>
                <tr>
                    <th>{{ lang._('Provider') }}</th>
                    <th>{{ lang._('Elevated groups') }}</th>
                    <th>{{ lang._('For') }}</th>
                    <th></th>
                </tr>
            </thead>
            <tbody id="providers-body"></tbody>
        </table>
    </div>
    <div class="text-muted" style="padding: 0 10px 10px;">
        {{ lang._('A step-up signs you in again at the provider, with the authentication it requires for elevation (usually MFA), and grants its elevated groups to your account for the time shown. Every session of your account holds them meanwhile.') }}
    </div>
</div>
