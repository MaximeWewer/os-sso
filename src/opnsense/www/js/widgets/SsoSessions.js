/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Dashboard widget: open SSO sessions per door, what went wrong in the last day, and the
 * certificates and client secrets that are about to stop the logins they carry, and the
 * IdPs the firewall can no longer reach.
 * Everything shown from the log is escaped: a username or a refusal reason comes from
 * an IdP claim or an unauthenticated request.
 */

export default class SsoSessions extends BaseTableWidget {
    constructor() {
        super();
        this.tickTimeout = 30;
    }

    getGridOptions() {
        return {
            sizeToContent: 650
        };
    }

    getMarkup() {
        let $container = $('<div></div>');
        $container.append(this.createTable('ssoSessionsCounts', {
            headerPosition: 'left'
        }));
        $container.append(this.createTable('ssoSessionsRecent', {
            headerPosition: 'none'
        }));
        return $container;
    }

    escape(value) {
        return $('<div/>').text(value === undefined || value === null ? '' : String(value)).html();
    }

    describe(event) {
        const f = event.fields || {};
        const who = [f.user, f.provider, f.ip].filter(v => v).map(v => this.escape(v)).join(' · ');
        const why = f.reason || f.action || f.common_name || f.error || '';
        const when = new Date(event.time * 1000).toLocaleTimeString();
        const label = this.translations[event.event] || event.event;
        return `<div>
            <i class="fa fa-exclamation-triangle text-warning"></i>&nbsp;
            <small>${this.escape(when)}</small>&nbsp;<b>${this.escape(label)}</b>
            ${who ? `<br/><small>${who}</small>` : ''}
            ${why ? `<br/><small class="text-muted">${this.escape(why)}</small>` : ''}
        </div>`;
    }

    async onWidgetTick() {
        const data = await this.ajaxCall('/api/sso/diagnostics/summary');
        if (!data || !data.sessions) {
            return;
        }
        if (!this.dataChanged('ssosessions', data)) {
            return;
        }
        const s = data.sessions;
        const c = data.counts || {};
        const failures = (c.login_failure || 0) + (c.rate_limited || 0) + (c.scim_auth_refused || 0);
        const rows = [
            [this.translations.webgui, String(s.webgui || 0)],
            [this.translations.vpn, String(s.vpn || 0)],
            [this.translations.portal, String(s.portal || 0)],
            [this.translations.failures, String(failures)],
        ];
        if (c.revocation_missed) {
            rows.push([this.translations.revocation_missed, `<span class="text-danger">${c.revocation_missed}</span>`]);
        }
        if (c.revalidation_failed) {
            rows.push([this.translations.revalidation_failed, `<span class="text-warning">${c.revalidation_failed}</span>`]);
        }
        // An IdP the scheduled probe could not reach: every login through it fails.
        (data.idps_down || []).forEach(idp => {
            const label = `${this.escape(this.translations.idp_unreachable)} <small>(${this.escape(idp.provider)})</small>`;
            const since = new Date(idp.since * 1000).toLocaleString();
            rows.push([label, `<span class="text-danger">${this.escape(this.translations.idp_down_since.replace('%s', since))}</span>`]);
        });
        // A certificate or client secret that ends soon stops every login it carries:
        // one row each, red once it has, orange in the month before.
        (data.credentials || []).forEach(cred => {
            const what = this.translations['cred_' + cred.credential] || cred.credential;
            const label = `${this.escape(what)} <small>(${this.escape(cred.provider)})</small>`;
            const value = cred.state === 'expired'
                ? `<span class="text-danger">${this.escape(this.translations.cred_expired)}</span>`
                : `<span class="text-warning">${this.escape(this.translations.cred_days.replace('%d', cred.days_left))}</span>`;
            rows.push([label, value]);
        });
        super.updateTable('ssoSessionsCounts', rows);

        const recent = (data.recent || []).slice(0, 5);
        super.updateTable('ssoSessionsRecent', recent.length
            ? recent.map(e => [this.describe(e)])
            : [[`<div class="text-muted">${this.escape(this.translations.nofailures)}</div>`]]);
    }
}
