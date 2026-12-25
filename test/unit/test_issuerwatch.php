<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Accounts are bound to a server's name and a subject. When the name starts standing for
 * another IdP, the links are that IdP's to use: the audit log has to say so.
 */

use OPNsense\SSO\AccountStamps;
use OPNsense\SSO\AuditLog;
use OPNsense\SSO\IssuerWatch;
use OPNsense\SSO\StateDir;
use OPNsense\SSO\Test\Tree;

T::group('IssuerWatch: a server that starts answering for another IdP');

if (!stateDirUsable()) {
    T::skip('the whole group', 'needs a writable /var/db/os-sso');
    return;
}
@unlink(StateDir::path('run') . '/provider-issuers.json');
$lines = [];
AuditLog::$sink = function (int $priority, string $line) use (&$lines) {
    $lines[] = $line;
};
$root = Tree::build([['name' => 'alice', 'uid' => '2100']]);
AccountStamps::add(Tree::user($root, 'alice'), 'sso_subject', 'kc|1001');
$server = function (array $fields) use ($root): void {
    unset($root->system->authserver);
    $node = $fields === [] ? null : $root->system->addChild('authserver');
    foreach ($fields as $key => $value) {
        $node->addChild($key, $value);
    }
};

$server(['type' => 'oidc', 'name' => 'kc', 'sso_issuer' => 'https://a.example/']);
eq(0, IssuerWatch::run(), 'the first look only remembers');
$server(['type' => 'oidc', 'name' => 'kc', 'sso_issuer' => 'https://a.example']);
eq(0, IssuerWatch::run(), 'a trailing slash is not another IdP');
$server(['type' => 'oidc', 'name' => 'kc', 'sso_issuer' => 'https://b.example']);
eq([1, 0], [IssuerWatch::run(), IssuerWatch::run()], 'a change is said once');
truthy(str_contains($lines[0] ?? '', 'event=provider_issuer_changed provider=kc old=https://a.example new=https://b.example links=1'), 'with both, and how many accounts it concerns');

$server([]);
eq(0, IssuerWatch::run(), 'a deleted server');
$server(['type' => 'saml', 'name' => 'kc', 'sso_idp_metadata_url' => 'https://c.example/md']);
eq(1, IssuerWatch::run(), 'does not hide what is added back under its name');
$server(['type' => 'saml', 'name' => 'kc', 'sso_idp_metadata_url' => 'https://c.example/md', 'sso_idp_entity_id' => 'urn:c']);
eq(0, IssuerWatch::run(), 'naming the same IdP more fully is no change');

AccountStamps::remove(Tree::user($root, 'alice'), 'sso_subject', 'kc|1001');
$server(['type' => 'oidc', 'name' => 'kc', 'sso_issuer' => 'https://d.example']);
eq(0, IssuerWatch::run(), 'nor is it worth a line with nobody bound');
@unlink(StateDir::path('run') . '/provider-issuers.json');
AuditLog::$sink = null;
