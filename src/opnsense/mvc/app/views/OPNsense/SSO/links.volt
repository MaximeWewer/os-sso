{#
 # Copyright (C) 2026 Maxime Wewer
 # SPDX-License-Identifier: BSD-2-Clause
 #}

<script>
    'use strict';

    /**
     * Which IdP identity owns which local account, set by hand. A login only binds an
     * account on a match it can trust and refuses the rest (an account with its own
     * password, an administrator another provider holds, strict binding); a link made
     * here is the operator's word instead, and the next login of that identity finds
     * the account by it whatever username it asserts.
     */
    $(document).ready(function () {

        // Account names come from config.xml, subjects from the IdP: escape both,
        // quotes included, since some land in attributes.
        function escapeHtml(value) {
            return $('<div/>').text(value === null || value === undefined ? '' : value).html()
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        }

        function options($select, values) {
            $select.empty();
            values.forEach(function (value) {
                $select.append($('<option/>').val(value).text(value));
            });
            $select.selectpicker('refresh');
        }

        function reload() {
            ajaxGet('/api/sso/links/list', {}, function (data) {
                data = data || {};
                options($('#link-user'), data.users || []);
                options($('#link-provider'), data.providers || []);
                var rows = (data.links || []).map(function (link) {
                    var badges = '';
                    if (link.privileged) {
                        badges += ' <span class="label label-warning">' + {{ lang._("privileged")|json_encode }} + '</span>';
                    }
                    if (link.disabled) {
                        badges += ' <span class="label label-default">' + {{ lang._("disabled")|json_encode }} + '</span>';
                    }
                    return '<tr><td>' + escapeHtml(link.user) + badges + '</td>'
                        + '<td>' + escapeHtml(link.provider) + '</td>'
                        + '<td><code>' + escapeHtml(link.subject) + '</code></td>'
                        + '<td>' + (link.last_login ? escapeHtml(new Date(link.last_login * 1000).toLocaleString())
                            : '<span class="text-muted">-</span>') + '</td>'
                        + '<td><button class="btn btn-default btn-xs unlink" data-user="' + escapeHtml(link.user)
                        + '" data-provider="' + escapeHtml(link.provider) + '"><i class="fa fa-chain-broken"></i> '
                        + {{ lang._("Unlink")|json_encode }} + '</button></td></tr>';
                });
                $('#links-body').html(rows.length ? rows.join('')
                    : '<tr><td colspan="5" class="text-muted">' + {{ lang._("No account is linked to an IdP identity yet.")|json_encode }} + '</td></tr>');
            });
        }

        function result(data) {
            var ok = data && data.status === 'ok';
            $('#link-result').toggleClass('text-danger', !ok).toggleClass('text-success', ok)
                .text(ok ? (data.changed ? {{ lang._("Done.")|json_encode }} : {{ lang._("Nothing to change.")|json_encode }})
                    : ((data && data.message) || {{ lang._("Failed.")|json_encode }}));
            reload();
        }

        $('#link-save').click(function () {
            var user = $('#link-user').val();
            if (!confirm({{ lang._("Whoever holds this IdP identity will be able to sign in as this account, with all its privileges. Link it?")|json_encode }})) {
                return;
            }
            ajaxCall('/api/sso/links/link', {
                user: user,
                provider: $('#link-provider').val(),
                subject: $('#link-subject').val()
            }, result);
        });

        $(document).on('click', '.unlink', function () {
            if (!confirm({{ lang._("Remove this link? Sessions opened through that provider on this account are ended.")|json_encode }})) {
                return;
            }
            ajaxCall('/api/sso/links/unlink', {user: $(this).data('user'), provider: $(this).data('provider')}, result);
        });

        reload();
    });
</script>

<div class="content-box" style="padding-bottom: 1.5em;">
    <div class="content-box-main">
        <div style="padding: 1em;">
            <p>{{ lang._('A login binds a local account to its IdP identity on its own only when the match is safe. It refuses an account with a local password, an administrator another provider already holds, and anything strict binding forbids. Link the account here instead: the next login of that identity finds it, whatever username it asserts.') }}</p>
            <p class="text-muted">{{ lang._('The identity is the OIDC subject (sub) or the SAML NameID. The SSO Diagnostics page shows it for open sessions, and the refused login in the audit log names the account it tried.') }}</p>
            <div class="form-inline">
                <select id="link-user" class="selectpicker" data-live-search="true" title="{{ lang._('Account') }}"></select>
                <select id="link-provider" class="selectpicker" title="{{ lang._('Provider') }}"></select>
                <input id="link-subject" type="text" class="form-control" style="min-width: 22em;"
                       placeholder="{{ lang._('IdP subject or NameID') }}"/>
                <button class="btn btn-primary" id="link-save"><i class="fa fa-link"></i> {{ lang._('Link') }}</button>
                <span id="link-result" style="margin-left: 1em;"></span>
            </div>
        </div>
        <div class="table-responsive">
        <table class="table table-striped table-condensed">
            <thead>
                <tr>
                    <th>{{ lang._('Account') }}</th>
                    <th>{{ lang._('Provider') }}</th>
                    <th>{{ lang._('IdP subject') }}</th>
                    <th>{{ lang._('Last SSO login') }}</th>
                    <th></th>
                </tr>
            </thead>
            <tbody id="links-body"></tbody>
        </table>
        </div>
    </div>
</div>
