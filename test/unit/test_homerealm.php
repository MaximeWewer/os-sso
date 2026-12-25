<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Home realm discovery: the domain of a typed address picks the provider, per door,
 * the most specific listing first; the address reaches an OIDC IdP as login_hint only
 * when it is a plain address; and the sign-in page offers the box only when some
 * provider of that door lists a domain.
 */

use OPNsense\SSO\HomeRealm;
use OPNsense\SSO\Protocol\OidcProtocol;

/** config.xml with the given authservers. */
function realmTree(array $servers): void
{
    $root = new SimpleXMLElement('<opnsense><system/></opnsense>');
    foreach ($servers as $server) {
        $node = $root->system->addChild('authserver');
        foreach ($server as $key => $value) {
            $node->addChild($key, htmlspecialchars($value, ENT_XML1));
        }
    }
    \OPNsense\Core\Config::useTree($root);
}

T::group('HomeRealm: reading what the operator and the person typed');

eq(['corp.example', 'example.org'], HomeRealm::parseDomains(' Corp.Example, @example.org corp.example'), 'domains are lower-cased, de-duplicated, a leading @ dropped');
eq([], HomeRealm::validateDomains('corp.example, eu.corp.example'), 'domain names pass');
eq(1, count(HomeRealm::validateDomains('corp.example, not a domain!')), 'anything else is refused');
eq(1, count(HomeRealm::validateDomains('localhost')), 'so is a bare label');

eq('corp.example', HomeRealm::domainOf(' Alice@Corp.Example '), 'the domain of an address');
eq('', HomeRealm::domainOf('alice'), 'a bare name has none');
eq('', HomeRealm::domainOf('alice@'), 'nor does a dangling @');
eq('alice@corp.example', HomeRealm::loginHint(' alice@corp.example '), 'a plain address is a hint');
eq('', HomeRealm::loginHint("alice@corp.example\r\nX: y"), 'not one carrying a line break');
eq('', HomeRealm::loginHint('"><script>@x.example'), 'nor markup');
eq('', HomeRealm::loginHint(str_repeat('a', 250) . '@x.example'), 'nor an oversized one');

T::group('HomeRealm: which provider an address goes to');

realmTree([
    ['type' => 'oidc', 'name' => 'corp', 'sso_email_domains' => 'corp.example'],
    ['type' => 'saml', 'name' => 'eu', 'sso_email_domains' => 'eu.corp.example', 'sso_services' => 'webgui'],
    ['type' => 'oidc', 'name' => 'guests', 'sso_email_domains' => 'guest.example', 'sso_services' => 'portal'],
    ['type' => 'jwt', 'name' => 'proxy', 'sso_email_domains' => 'proxy.example'],
    ['type' => 'oidc', 'name' => 'plain'],
]);
eq(['name' => 'corp', 'type' => 'oidc'], HomeRealm::providerFor('alice@corp.example', 'webgui'), 'an exact domain');
eq(['name' => 'corp', 'type' => 'oidc'], HomeRealm::providerFor('bob@paris.corp.example', 'webgui'), 'a subdomain of a listed one');
eq(['name' => 'eu', 'type' => 'saml'], HomeRealm::providerFor('carl@eu.corp.example', 'webgui'), 'the most specific listing wins');
eq(['name' => 'corp', 'type' => 'oidc'], HomeRealm::providerFor('carl@eu.corp.example', 'portal'), 'on a door that provider does not serve, the next one');
eq(null, HomeRealm::providerFor('guest@guest.example', 'webgui'), 'a portal-only provider is no way into the WebGUI');
eq(['name' => 'guests', 'type' => 'oidc'], HomeRealm::providerFor('guest@guest.example', 'portal'), 'but takes its guests on the portal');
eq(null, HomeRealm::providerFor('x@proxy.example', 'webgui'), 'forward-auth is started by its proxy, never by the box');
eq(null, HomeRealm::providerFor('x@notcorp.example', 'webgui'), 'a domain merely ending the same way does not match');
eq(null, HomeRealm::providerFor('x@corp.example', 'vpn'), 'the VPN has no sign-in page to put the box on');
truthy(HomeRealm::offered('webgui'), 'the box is offered where a provider lists domains');
eq([], HomeRealm::overlaps(), 'no domain is listed twice here');

realmTree([['type' => 'oidc', 'name' => 'plain']]);
falsy(HomeRealm::offered('webgui'), 'and not where none does');

realmTree([
    ['type' => 'oidc', 'name' => 'a', 'sso_email_domains' => 'corp.example'],
    ['type' => 'saml', 'name' => 'b', 'sso_email_domains' => 'corp.example', 'sso_services' => 'portal'],
]);
eq(['corp.example' => ['a', 'b']], HomeRealm::overlaps(), 'a domain two providers list on one door is reported');
eq(['name' => 'a', 'type' => 'oidc'], HomeRealm::providerFor('x@corp.example', 'portal'), 'and goes to the first');

T::group('HomeRealm: where the browser is sent');

eq(
    '/api/sso/oidc/login?provider=corp&login_hint=alice%40corp.example',
    HomeRealm::loginUrl(['name' => 'corp', 'type' => 'oidc'], 'alice@corp.example'),
    'OIDC gets the address as login_hint'
);
eq(
    '/api/sso/saml/login?provider=eu&cp=3&cpurl=example.com%2F',
    HomeRealm::loginUrl(['name' => 'eu', 'type' => 'saml'], 'carl@eu.corp.example', '3', 'example.com/'),
    'SAML does not, and the portal zone rides along'
);

$oidc = new OidcProtocol([
    'issuer' => 'https://idp.example',
    'client_id' => 'firewall',
    'redirect_uri' => 'https://fw.example/api/sso/oidc/callback',
]);
(new ReflectionProperty($oidc, 'discovery'))->setValue($oidc, [
    'issuer' => 'https://idp.example',
    'authorization_endpoint' => 'https://idp.example/auth',
]);
$_SESSION = [];
parse_str((string)parse_url($oidc->startLogin('/', 'alice@corp.example'), PHP_URL_QUERY), $sent);
eq('alice@corp.example', $sent['login_hint'] ?? null, 'the authorization request carries the hint');
parse_str((string)parse_url($oidc->startLogin('/', "evil\n@x.example"), PHP_URL_QUERY), $sent);
falsy(isset($sent['login_hint']), 'a hint that is not a plain address is dropped');
parse_str((string)parse_url($oidc->startLogin('/'), PHP_URL_QUERY), $sent);
falsy(isset($sent['login_hint']), 'and none is sent by default');
$_SESSION = [];

T::group('HomeRealm: the WebGUI login page');

/** What the login page would get, keyed by id. */
$loginPage = function (array $servers): array {
    realmTree($servers);
    $out = [];
    foreach ((new \OPNsense\Auth\SSOProviders\SsoProviderContainer())->listProviders() as $provider) {
        $out[$provider->id] = $provider;
    }
    return $out;
};

$providers = $loginPage([
    ['type' => 'oidc', 'name' => 'corp', 'sso_email_domains' => 'corp.example', 'sso_hide_button' => '1'],
]);
truthy(isset($providers['sso-discovery']), 'the e-mail box is on the page');
truthy(isset($providers['sso-separator']), 'under the separator, even with every button hidden');
truthy(str_contains($providers['sso-discovery']->html_content, 'action="/api/sso/discovery/login"'), 'posting to the discovery endpoint');
falsy(isset($providers['sso-oidc-corp']), 'the hidden button stays hidden');
falsy(isset($loginPage([['type' => 'oidc', 'name' => 'corp']])['sso-discovery']), 'no box when no provider lists a domain');
