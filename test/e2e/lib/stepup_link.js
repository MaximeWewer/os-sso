/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Print the address the "Step up" button of a provider leads to.
 *
 *   node stepup_link.js <page.html> <status.json> <provider>
 *
 * Runs the script of the SSO Elevation page, as the firewall served it, on the answer of
 * /api/sso/elevation/status, and reads the link back the way a browser does. The suites
 * have no browser, and calling the step-up URL directly missed a button whose link was
 * escaped twice: it lost "stepup=1" and only led to the dashboard.
 */
'use strict';

const fs = require('fs');

const [pageFile, statusFile, provider] = process.argv.slice(2);
const page = fs.readFileSync(pageFile, 'utf8');
const status = JSON.parse(fs.readFileSync(statusFile, 'utf8'));

const source = [...page.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)]
    .map((m) => m[1]).find((s) => s.includes('/api/sso/elevation/status'));
if (!source) {
    console.error('no elevation script in the page');
    process.exit(1);
}

/* What the page uses of jQuery: text() then html() escapes, html(x) fills an element. */
const filled = {};
const escapeText = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
const $ = (selector) => {
    let text = '';
    const element = {
        ready: (f) => { f(); return element; },
        text: (value) => { text = value; return element; },
        html: (value) => {
            if (value === undefined) {
                return escapeText(text);
            }
            filled[selector] = value;
            return element;
        },
        toggle: () => element,
        click: () => element,
    };
    return element;
};
const ajaxGet = (url, data, done) => done(status);
new Function('$', 'document', 'ajaxGet', 'ajaxCall', source)($, {}, ajaxGet, () => {});

/* One decoding, as a browser does on an attribute: twice-escaped stays wrong here. */
const entities = { amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'" };
const decode = (s) => s.replace(/&(amp|lt|gt|quot|#39);/g, (m, name) => entities[name]);

const row = (filled['#providers-body'] || '').split('</tr>')
    .find((r) => decode(r).includes('<td>' + provider + '</td>'));
const link = row && row.match(/<a [^>]*href="([^"]*)"/);
if (!link) {
    console.error('no Step up button for ' + provider);
    process.exit(1);
}
console.log(decode(link[1]));
