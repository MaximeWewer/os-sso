{#
 # Copyright (C) 2026 Maxime Wewer
 # SPDX-License-Identifier: BSD-2-Clause
 #}

<script>
    'use strict';

    /**
     * Mostly read-only: the point is to answer, without reading syslog, does the IdP
     * actually respond, is it the one I configured, which URLs do I have to register
     * there, and who is signed in. The three buttons that do change something -- flush
     * the caches, end a session, end all of them -- are the ones an operator otherwise
     * has to do by disabling an account or waiting out a timeout.
     */
    $(document).ready(function () {

        // Every value below is interpolated into markup, and several of them land inside
        // a double-quoted attribute (data-provider, data-id). .text().html() escapes the
        // markup characters but NOT quotes, which is enough for a text node and not for
        // an attribute -- so add them here rather than leaving the difference to whoever
        // adds the next field. Provider and account names reach this from config.xml,
        // subjects reach it from the IdP.
        function escapeHtml(value) {
            return $('<div/>').text(value === null || value === undefined ? '' : value).html()
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;');
        }

        // The element id a provider's test result is written into. Derived from the raw
        // name in both places that need it -- the row that creates the element and the
        // click handler that looks it up -- because escaping first and stripping after
        // gives two different answers for the same name, and the result would then be
        // written to an element nobody reads. \W leaves nothing an attribute can carry.
        function slug(name) {
            return String(name).replace(/\W/g, '_');
        }

        function stamp(seconds) {
            if (!seconds) { return '-'; }
            return new Date(seconds * 1000).toLocaleString();
        }

        function urlRows(urls) {
            return Object.keys(urls).map(function (label) {
                return '<div class="small"><em>' + escapeHtml(label) + ':</em> <code>'
                    + escapeHtml(urls[label]) + '</code></div>';
            }).join('');
        }

        function flags(provider) {
            var out = [];
            if (provider.required_groups) {
                out.push({{ lang._("required groups:")|json_encode }} + ' ' + escapeHtml(provider.required_groups));
            } else {
                out.push('<span class="text-warning">' + {{ lang._("no required groups (any IdP account may log in)")|json_encode }} + '</span>');
            }
            if (provider.default_groups) {
                out.push({{ lang._("default groups:")|json_encode }} + ' ' + escapeHtml(provider.default_groups));
            }
            if (provider.create_users) { out.push({{ lang._("auto-creates users")|json_encode }}); }
            if (provider.group_sync) { out.push({{ lang._("strict group sync")|json_encode }}); }
            if (provider.deprovision) { out.push({{ lang._("deprovisions on refusal")|json_encode }}); }
            if (provider.inactive_days > 0) {
                out.push({{ lang._("disables accounts unused for")|json_encode }} + ' ' + provider.inactive_days + ' ' + {{ lang._("days")|json_encode }});
            }
            if (provider.email_domains) {
                out.push({{ lang._("e-mail domains:")|json_encode }} + ' ' + escapeHtml(provider.email_domains));
            }
            if (provider.scim) { out.push('<span class="text-success">' + {{ lang._("SCIM provisioning")|json_encode }} + '</span>'); }
            out.push(provider.session_lifetime > 0
                ? {{ lang._("session lifetime:")|json_encode }} + ' ' + provider.session_lifetime + 's'
                : '<span class="text-muted">' + {{ lang._("no maximum session lifetime")|json_encode }} + '</span>');
            if (!provider.base_url_configured) {
                out.push('<span class="text-danger">' + {{ lang._("Base URL not set (derived from the request Host)")|json_encode }} + '</span>');
            }
            return out.join(' &middot; ');
        }

        // Certificates and client secrets with a date, soonest first. What has a date is
        // what stops the logins on that day, so the colour says how close it is.
        var credentialLabels = {
            client_secret: {{ lang._("client secret")|json_encode }},
            mtls_certificate: {{ lang._("mutual-TLS certificate")|json_encode }},
            idp_certificate: {{ lang._("IdP signing certificate")|json_encode }},
            idp_certificate_metadata: {{ lang._("IdP signing certificate (from metadata)")|json_encode }},
            metadata_signing_certificate: {{ lang._("metadata signing certificate")|json_encode }},
            sp_certificate: {{ lang._("SP certificate")|json_encode }},
            signer_certificate: {{ lang._("signer certificate")|json_encode }}
        };
        function credentials(list) {
            return (list || []).map(function (cred) {
                var css = {expired: 'text-danger', expiring: 'text-warning', replaced: 'text-muted'}[cred.state] || 'text-success';
                var when = cred.state === 'expired'
                    ? {{ lang._("expired on")|json_encode }}
                    : (cred.state === 'replaced' ? {{ lang._("being replaced, ends")|json_encode }} : {{ lang._("expires")|json_encode }});
                return '<div class="small ' + css + '"><i class="fa fa-certificate"></i> '
                    + escapeHtml(credentialLabels[cred.credential] || cred.credential)
                    + (cred.subject ? ' <code>' + escapeHtml(cred.subject) + '</code>' : '')
                    + ' &middot; ' + escapeHtml(when) + ' ' + escapeHtml(new Date(cred.expires_at * 1000).toLocaleDateString())
                    + (cred.state === 'expired' ? '' : ' (' + escapeHtml(String(cred.days_left)) + ' ' + {{ lang._("days")|json_encode }} + ')')
                    + '</div>';
            }).join('');
        }

        // What the scheduled probe (every 10 minutes) last found: the Test button asks
        // now, this says whether the IdP has been answering meanwhile.
        function health(h) {
            if (!h) {
                return '';
            }
            var checked = new Date(h.checked * 1000).toLocaleString();
            if (h.state === 'up') {
                return '<div class="small text-success"><i class="fa fa-heartbeat"></i> '
                    + {{ lang._("IdP answering, last checked")|json_encode }} + ' ' + escapeHtml(checked) + '</div>';
            }
            var css = h.state === 'down' ? 'text-danger' : 'text-warning';
            var what = h.state === 'down'
                ? {{ lang._("IdP unreachable since")|json_encode }} + ' ' + escapeHtml(new Date(h.since * 1000).toLocaleString())
                : {{ lang._("IdP did not answer the last check")|json_encode }} + ' (' + escapeHtml(checked) + ')';
            return '<div class="small ' + css + '"><i class="fa fa-heartbeat"></i> ' + what
                + (h.error ? ' &middot; <code>' + escapeHtml(h.error) + '</code>' : '') + '</div>';
        }

        function renderProviders(data) {
            var $shared = $('#shared-uids').hide().find('ul').empty();
            (data.shared_uids || []).forEach(function (entry) {
                $shared.append('<li>uid <code>' + escapeHtml(entry.uid) + '</code>: '
                    + entry.accounts.map(escapeHtml).join(', ') + '</li>');
            });
            if (data.shared_uids && data.shared_uids.length > 0) {
                $('#shared-uids').show();
            }
            var $overlaps = $('#domain-overlaps').hide().find('ul').empty();
            (data.domain_overlaps || []).forEach(function (entry) {
                $overlaps.append('<li><code>' + escapeHtml(entry.domain) + '</code>: '
                    + entry.providers.map(escapeHtml).join(', ') + '</li>');
            });
            if (data.domain_overlaps && data.domain_overlaps.length > 0) {
                $('#domain-overlaps').show();
            }
            var $standing = $('#standing-elevated').hide().find('ul').empty();
            (data.standing_elevated || []).forEach(function (entry) {
                $standing.append('<li><code>' + escapeHtml(entry.group) + '</code>: '
                    + entry.accounts.map(escapeHtml).join(', ') + '</li>');
            });
            if (data.standing_elevated && data.standing_elevated.length > 0) {
                $('#standing-elevated').show();
            }
            var $unbounded = $('#unbounded-exchanges').hide().find('ul').empty();
            (data.unbounded_exchanges || []).forEach(function (name) {
                $unbounded.append('<li><code>' + escapeHtml(name) + '</code></li>');
            });
            if (data.unbounded_exchanges && data.unbounded_exchanges.length > 0) {
                $('#unbounded-exchanges').show();
            }
            var $body = $('#providers-body').empty();
            if (!data.providers || data.providers.length === 0) {
                $body.append('<tr><td colspan="4"><em>' + {{ lang._("No SSO authentication server is configured yet.")|json_encode }} + '</em></td></tr>');
                return;
            }
            data.providers.forEach(function (provider) {
                $body.append(
                    '<tr>'
                    + '<td><strong>' + escapeHtml(provider.name) + '</strong></td>'
                    + '<td>' + escapeHtml(provider.type.toUpperCase()) + '</td>'
                    + '<td>' + urlRows(provider.urls) + '<div class="small">' + flags(provider) + '</div>'
                    + health(provider.health) + credentials(provider.credentials) + '</td>'
                    + '<td>'
                    + '<button class="btn btn-xs btn-default check-btn" data-provider="'
                    + escapeHtml(provider.name) + '">' + {{ lang._("Test")|json_encode }} + '</button>'
                    + '<div class="check-result small" id="check-' + slug(provider.name) + '"></div>'
                    + '</td>'
                    + '</tr>'
                );
            });
        }

        function renderCheck($target, data) {
            if (data.status !== 'ok') {
                $target.html('<span class="text-danger">' + escapeHtml(data.message || {{ lang._("failed")|json_encode }}) + '</span>');
                return;
            }
            var rows = Object.keys(data)
                .filter(function (key) { return key !== 'status' && data[key] !== '' && data[key] !== null; })
                .map(function (key) {
                    return '<div><em>' + escapeHtml(key) + ':</em> ' + escapeHtml(String(data[key])) + '</div>';
                });
            $target.html('<span class="text-success">' + {{ lang._("reachable")|json_encode }} + '</span>' + rows.join(''));
        }

        function renderSessions(data) {
            var $body = $('#sessions-body').empty();
            if (!data.sessions || data.sessions.length === 0) {
                $body.append('<tr><td colspan="7"><em>' + {{ lang._("Nothing is open.")|json_encode }} + '</em></td></tr>');
                return;
            }
            data.sessions.forEach(function (session) {
                $body.append(
                    '<tr>'
                    + '<td>' + escapeHtml(session.username) + '</td>'
                    + '<td>' + escapeHtml(session.kind || 'webgui') + '</td>'
                    + '<td>' + escapeHtml(session.provider) + '</td>'
                    + '<td class="small">' + escapeHtml(session.subject) + '</td>'
                    + '<td>' + escapeHtml(stamp(session.started)) + '</td>'
                    + '<td>' + (session.expires_at ? escapeHtml(stamp(session.expires_at))
                        : '<span class="text-muted">' + {{ lang._("idle timeout only")|json_encode }} + '</span>') + '</td>'
                    + '<td><button class="btn btn-xs btn-default end-session" data-id="'
                    + escapeHtml(session.id) + '" title="' + {{ lang._("End this session now.")|json_encode }} + '">'
                    + '<i class="fa fa-sign-out"></i> ' + {{ lang._("End")|json_encode }} + '</button></td>'
                    + '</tr>'
                );
            });
        }

        function reload() {
            ajaxGet('/api/sso/diagnostics/providers', {}, renderProviders);
            ajaxGet('/api/sso/diagnostics/sessions', {}, renderSessions);
        }

        $(document).on('click', '.check-btn', function () {
            var provider = $(this).data('provider');
            var $target = $('#check-' + slug(provider));
            $target.html('<i class="fa fa-spinner fa-spin"></i>');
            ajaxGet('/api/sso/diagnostics/check/' + encodeURIComponent(provider), {}, function (data) {
                renderCheck($target, data || {});
            });
        });

        // Ending a session is the one destructive thing on this page, so it asks first
        // and then reloads the list rather than leaving a row that no longer exists.
        $(document).on('click', '.end-session', function () {
            var id = $(this).data('id');
            if (!id || !confirm({{ lang._("End this SSO session? The user will have to sign in again.")|json_encode }})) {
                return;
            }
            ajaxCall('/api/sso/diagnostics/endSession/' + encodeURIComponent(id), {}, function () {
                reload();
            });
        });

        $('#end-all-sessions').click(function () {
            if (!confirm({{ lang._("End every open SSO session, including your own if you signed in through SSO?")|json_encode }})) {
                return;
            }
            var $button = $(this).prop('disabled', true);
            ajaxCall('/api/sso/diagnostics/endAllSessions', {}, function (data) {
                $button.prop('disabled', false);
                $('#sessions-result').text(data && data.status === 'ok'
                    ? {{ lang._("Ended")|json_encode }} + ' ' + data.ended + ' ' + {{ lang._("session(s).")|json_encode }}
                    : {{ lang._("Failed.")|json_encode }});
                reload();
            });
        });

        $('#flush-caches').click(function () {
            var $button = $(this).prop('disabled', true);
            ajaxCall('/api/sso/diagnostics/flushCaches', {}, function (data) {
                $button.prop('disabled', false);
                $('#flush-result').text(data && data.status === 'ok'
                    ? {{ lang._("Dropped")|json_encode }} + ' ' + data.removed + ' ' + {{ lang._("cached file(s).")|json_encode }}
                    : {{ lang._("Failed.")|json_encode }});
            });
        });

        $('#reload').click(reload);
        reload();
    });
</script>

<style>
    /* IdP endpoints and JWKS URLs are longer than any column can be; let them wrap
       rather than stretch the page sideways. */
    #providers-body code, #providers-body .check-result { word-break: break-all; }
    #providers-body .check-result { max-width: 34em; }
</style>

<div class="content-box" style="padding-bottom: 1.5em;">
    <div class="content-box-main">
        <div style="padding: 1em;">
            <button class="btn btn-primary" id="reload">
                <i class="fa fa-refresh"></i> {{ lang._('Refresh') }}
            </button>
            <button class="btn btn-default" id="flush-caches"
                    title="{{ lang._('Drop the cached discovery documents, JWKS, SAML metadata and icons so the next login refetches them.') }}">
                <i class="fa fa-trash"></i> {{ lang._('Flush caches') }}
            </button>
            <span id="flush-result" class="text-muted" style="margin-left: 1em;"></span>
        </div>

        <div id="shared-uids" class="alert alert-danger" style="margin: 0 1em 1em; display: none;">
            <strong>{{ lang._('Local accounts share a uid.') }}</strong>
            {{ lang._('Accounts on the same uid share their group memberships, so each holds the privileges of the other. SSO logins and SCIM refuse these accounts until each has a uid of its own: review their groups, then delete and recreate the account that should not have that uid.') }}
            <ul style="margin: 0.5em 0 0;"></ul>
        </div>

        <div id="standing-elevated" class="alert alert-warning" style="margin: 0 1em 1em; display: none;">
            <strong>{{ lang._('SSO accounts are in an elevated group for good.') }}</strong>
            {{ lang._('These memberships came from no step-up, so nothing ends them and no step-up is needed to use them: given by hand, or granted before os-sso kept a record. Remove those that should only be held after a step-up.') }}
            <ul style="margin: 0.5em 0 0;"></ul>
        </div>

        <div id="unbounded-exchanges" class="alert alert-warning" style="margin: 0 1em 1em; display: none;">
            <strong>{{ lang._('A token can be traded for an API key until it expires.') }}</strong>
            {{ lang._('These servers have API token exchange on with neither a maximum token age nor single-use tokens, so a stolen token works from any address for as long as it is valid. Set the one that suits how the tokens are issued.') }}
            <ul style="margin: 0.5em 0 0;"></ul>
        </div>

        <div id="domain-overlaps" class="alert alert-warning" style="margin: 0 1em 1em; display: none;">
            <strong>{{ lang._('An e-mail domain is listed by several providers.') }}</strong>
            {{ lang._('The e-mail box sends an address to one provider only: the most specific listing, then the server configured first. Keep each domain on one provider per door.') }}
            <ul style="margin: 0.5em 0 0;"></ul>
        </div>

        <h2 style="padding-left: 0.6em;">{{ lang._('Providers') }}</h2>
        <div class="table-responsive">
        <table class="table table-striped table-condensed">
            <thead>
                <tr>
                    <th>{{ lang._('Name') }}</th>
                    <th>{{ lang._('Type') }}</th>
                    <th>{{ lang._('URLs to register at the IdP, and policy') }}</th>
                    <th>{{ lang._('Connectivity') }}</th>
                </tr>
            </thead>
            <tbody id="providers-body"></tbody>
        </table>
        </div>

        <h2 style="padding-left: 0.6em;">
            {{ lang._('Open SSO access') }}
            <button class="btn btn-default btn-xs" id="end-all-sessions" style="margin-left: 0.8em;"
                    title="{{ lang._('End every session os-sso opened.') }}">
                <i class="fa fa-sign-out"></i> {{ lang._('End all') }}
            </button>
            <span id="sessions-result" class="text-muted small" style="margin-left: 0.6em;"></span>
        </h2>
        <div class="table-responsive">
        <table class="table table-striped table-condensed">
            <thead>
                <tr>
                    <th>{{ lang._('User') }}</th>
                    <th>{{ lang._('Access') }}</th>
                    <th>{{ lang._('Provider') }}</th>
                    <th>{{ lang._('IdP subject') }}</th>
                    <th>{{ lang._('Signed in') }}</th>
                    <th>{{ lang._('Expires') }}</th>
                    <th></th>
                </tr>
            </thead>
            <tbody id="sessions-body"></tbody>
        </table>
        </div>
    </div>
</div>
