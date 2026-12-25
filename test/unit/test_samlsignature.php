<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * php-saml verifies whatever SignatureMethod the message declares, and the vendored
 * version has no option to refuse a broken one -- so the plugin reads the algorithms
 * back off the validated document itself. What matters here is that the lookup finds
 * them whatever prefix the IdP used, and looks only where a validated signature lives.
 */

use OPNsense\SSO\Protocol\SamlProtocol;

T::group('SamlProtocol: broken signature algorithms');

/** A response carrying one signature, at $where ('response' or 'assertion'). */
function samlResponse(string $sigAlg, string $digestAlg, string $where = 'assertion', string $prefix = 'saml2'): string
{
    $p = $prefix;
    $signature = "<ds:Signature xmlns:ds='http://www.w3.org/2000/09/xmldsig#'>"
        . "<ds:SignedInfo>"
        . "<ds:SignatureMethod Algorithm='{$sigAlg}'/>"
        . "<ds:Reference URI='#a1'><ds:DigestMethod Algorithm='{$digestAlg}'/>"
        . "<ds:DigestValue>x</ds:DigestValue></ds:Reference>"
        . "</ds:SignedInfo><ds:SignatureValue>y</ds:SignatureValue></ds:Signature>";
    return "<{$p}p:Response xmlns:{$p}p='urn:oasis:names:tc:SAML:2.0:protocol' "
        . "xmlns:{$p}='urn:oasis:names:tc:SAML:2.0:assertion' ID='r1'>"
        . ($where === 'response' ? $signature : '')
        . "<{$p}:Assertion ID='a1'>"
        . ($where === 'assertion' ? $signature : '')
        . "<{$p}:Subject><{$p}:NameID>alice</{$p}:NameID></{$p}:Subject>"
        . "</{$p}:Assertion></{$p}p:Response>";
}

$rsaSha256 = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256';
$rsaSha1 = 'http://www.w3.org/2000/09/xmldsig#rsa-sha1';
$sha256 = 'http://www.w3.org/2001/04/xmlenc#sha256';
$sha1 = 'http://www.w3.org/2000/09/xmldsig#sha1';

eq('', SamlProtocol::weakAlgorithm(samlResponse($rsaSha256, $sha256)), 'RSA-SHA256 over SHA-256 passes');
eq($rsaSha1, SamlProtocol::weakAlgorithm(samlResponse($rsaSha1, $sha256)), 'an RSA-SHA1 signature is named');
// A strong signature over a SHA-1 digest commits to nothing more than the digest does.
eq($sha1, SamlProtocol::weakAlgorithm(samlResponse($rsaSha256, $sha1)), 'a SHA-1 reference digest is caught too');
eq(
    $rsaSha1,
    SamlProtocol::weakAlgorithm(samlResponse($rsaSha1, $sha256, 'response')),
    'the response-level signature is checked as well as the assertion one'
);

// Prefixes are the IdP's choice: Keycloak sends saml2p/saml2, Authentik samlp/saml,
// ADFS its own. The lookup goes by namespace URI.
foreach (['saml2', 'saml', 'x'] as $prefix) {
    eq(
        $rsaSha1,
        SamlProtocol::weakAlgorithm(samlResponse($rsaSha1, $sha256, 'assertion', $prefix)),
        "found under the {$prefix} prefix"
    );
}

eq('', SamlProtocol::weakAlgorithm(''), 'nothing to read is not a failure');
eq('', SamlProtocol::weakAlgorithm('<not xml'), 'nor is a document we cannot parse (php-saml already did)');

// A signature somewhere else in the document is not one php-saml validated, so it must
// not refuse an otherwise sound response.
$elsewhere = "<samlp:Response xmlns:samlp='urn:oasis:names:tc:SAML:2.0:protocol' "
    . "xmlns:saml='urn:oasis:names:tc:SAML:2.0:assertion'><saml:Advice>"
    . "<ds:Signature xmlns:ds='http://www.w3.org/2000/09/xmldsig#'><ds:SignedInfo>"
    . "<ds:SignatureMethod Algorithm='{$rsaSha1}'/></ds:SignedInfo></ds:Signature>"
    . "</saml:Advice></samlp:Response>";
eq('', SamlProtocol::weakAlgorithm($elsewhere), 'a signature outside the validated positions is ignored');

T::group('SamlProtocol: the same rule over a metadata document');

// A pinned metadata document is signed too, and it is what names the keys every future
// assertion is checked with -- so it is held to the same algorithms, at the positions a
// metadata signature actually sits (SamlMetadata::SIGNATURE_PATHS).
$metadataPaths = ['/md:EntityDescriptor/ds:Signature', '/md:EntitiesDescriptor/ds:Signature'];

/** A metadata document signed at its root, $root being EntityDescriptor or EntitiesDescriptor. */
function samlMetadata(string $sigAlg, string $digestAlg, string $root = 'EntityDescriptor'): string
{
    $signature = "<ds:Signature xmlns:ds='http://www.w3.org/2000/09/xmldsig#'><ds:SignedInfo>"
        . "<ds:SignatureMethod Algorithm='{$sigAlg}'/>"
        . "<ds:Reference URI='#m1'><ds:DigestMethod Algorithm='{$digestAlg}'/>"
        . "<ds:DigestValue>x</ds:DigestValue></ds:Reference>"
        . "</ds:SignedInfo><ds:SignatureValue>y</ds:SignatureValue></ds:Signature>";
    return "<md:{$root} xmlns:md='urn:oasis:names:tc:SAML:2.0:metadata' ID='m1'>"
        . $signature . "</md:{$root}>";
}

eq(
    '',
    SamlProtocol::weakAlgorithmAt(samlMetadata($rsaSha256, $sha256), $metadataPaths),
    'a metadata document signed RSA-SHA256 over SHA-256 passes'
);
eq(
    $rsaSha1,
    SamlProtocol::weakAlgorithmAt(samlMetadata($rsaSha1, $sha256), $metadataPaths),
    'an RSA-SHA1 metadata signature is named'
);
eq(
    $sha1,
    SamlProtocol::weakAlgorithmAt(samlMetadata($rsaSha256, $sha1), $metadataPaths),
    'and so is a SHA-1 digest under a strong one'
);
// A federation aggregate signs the EntitiesDescriptor rather than each entity.
eq(
    $rsaSha1,
    SamlProtocol::weakAlgorithmAt(samlMetadata($rsaSha1, $sha256, 'EntitiesDescriptor'), $metadataPaths),
    'the aggregate-level signature is checked as well'
);

T::group('SamlProtocol: the authentication context that came back');

/** A response whose assertion declares $contexts (none when empty). */
function samlContexts(array $contexts): string
{
    $statements = '';
    foreach ($contexts as $context) {
        $statements .= "<saml:AuthnStatement AuthnInstant='2026-01-01T00:00:00Z'><saml:AuthnContext>"
            . "<saml:AuthnContextClassRef>{$context}</saml:AuthnContextClassRef>"
            . "</saml:AuthnContext></saml:AuthnStatement>";
    }
    return "<samlp:Response xmlns:samlp='urn:oasis:names:tc:SAML:2.0:protocol' "
        . "xmlns:saml='urn:oasis:names:tc:SAML:2.0:assertion'><saml:Assertion>"
        . ($statements ?: "<saml:AuthnStatement AuthnInstant='2026-01-01T00:00:00Z'/>")
        . "</saml:Assertion></samlp:Response>";
}

$mfa = 'urn:oasis:names:tc:SAML:2.0:ac:classes:MultiFactor';
$password = 'urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport';

eq([$mfa], SamlProtocol::authnContexts(samlContexts([$mfa])), 'the declared context is read back');
eq([$password, $mfa], SamlProtocol::authnContexts(samlContexts([$password, $mfa])), 'several statements are all read');
eq([$mfa], SamlProtocol::authnContexts(samlContexts([$mfa, $mfa])), 'repeats collapse');
// An assertion that says nothing about how the user authenticated is the case that
// matters: it must read as absent, so the caller refuses rather than assumes.
eq([], SamlProtocol::authnContexts(samlContexts([])), 'an assertion with no context reads as none');
eq([], SamlProtocol::authnContexts(''), 'nothing to read is not a context');
eq([], SamlProtocol::authnContexts('<not xml'), 'nor is an unparsable document');

// The response outside the assertion is not signed, and its Extensions element takes
// foreign markup: a statement written there by the user must not be read.
$injected = str_replace(
    '<saml:Assertion>',
    "<samlp:Extensions><saml:AuthnStatement AuthnInstant='2099-01-01T00:00:00Z'><saml:AuthnContext>"
        . "<saml:AuthnContextClassRef>{$mfa}</saml:AuthnContextClassRef></saml:AuthnContext>"
        . "</saml:AuthnStatement></samlp:Extensions><saml:Assertion>",
    samlContexts([$password])
);
throws(
    fn() => SamlProtocol::authnContexts($injected),
    'outside its assertion',
    'an AuthnStatement written outside the signed assertion is refused, not read'
);
$instant = new ReflectionMethod(SamlProtocol::class, 'authnInstant');
throws(fn() => $instant->invoke(null, $injected), 'outside its assertion', 'and so is its AuthnInstant');
eq(
    strtotime('2026-01-01T00:00:00Z'),
    $instant->invoke(null, samlContexts([$password])),
    'the assertion\'s own AuthnInstant is still read'
);

T::group('SamlProtocol: a Single Logout message posted rather than redirected');

// php-saml only knows the redirect binding's query signature for logout messages, so
// the embedded one is verified here -- and everything below is a refusal, because that
// verification is the only thing standing between a stranger and "log everybody out".
$sloProtocol = new SamlProtocol([
    'provider_name' => 'kc',
    'base_url' => 'https://fw.example',
    'sp_entity_id' => 'https://fw.example/api/sso/saml/metadata?provider=kc',
    'acs_url' => 'https://fw.example/api/sso/saml/acs?provider=kc',
    'idp_entity_id' => 'https://idp.example',
    'idp_sso_url' => 'https://idp.example/sso',
    'idp_x509' => 'MIIB-not-a-real-certificate',
]);

$unsigned = base64_encode(
    "<samlp:LogoutRequest xmlns:samlp='urn:oasis:names:tc:SAML:2.0:protocol' "
    . "xmlns:saml='urn:oasis:names:tc:SAML:2.0:assertion' ID='r1'>"
    . "<saml:Issuer>https://idp.example</saml:Issuer><saml:NameID>alice</saml:NameID>"
    . "</samlp:LogoutRequest>"
);
throws(
    fn() => $sloProtocol->processSloPost('', ['SAMLRequest' => $unsigned]),
    'carries no signature',
    'an unsigned posted LogoutRequest is refused'
);
throws(
    fn() => $sloProtocol->processSloPost('', ['SAMLRequest' => 'not base64 at all !!']),
    'carries no signature',
    'so is one that does not decode'
);

$sha1Signed = base64_encode(
    "<samlp:LogoutRequest xmlns:samlp='urn:oasis:names:tc:SAML:2.0:protocol' "
    . "xmlns:saml='urn:oasis:names:tc:SAML:2.0:assertion' ID='r1'>"
    . "<saml:Issuer>https://idp.example</saml:Issuer>"
    . "<ds:Signature xmlns:ds='http://www.w3.org/2000/09/xmldsig#'><ds:SignedInfo>"
    . "<ds:SignatureMethod Algorithm='{$rsaSha1}'/></ds:SignedInfo>"
    . "<ds:SignatureValue>x</ds:SignatureValue></ds:Signature>"
    . "</samlp:LogoutRequest>"
);
throws(
    fn() => $sloProtocol->processSloPost('', ['SAMLRequest' => $sha1Signed]),
    'broken algorithm',
    'a posted message signed with SHA-1 is refused before its signature is even checked'
);

$sha256Signed = str_replace($rsaSha1, $rsaSha256, base64_decode($sha1Signed));
throws(
    fn() => $sloProtocol->processSloPost('', ['SAMLRequest' => base64_encode($sha256Signed)]),
    'does not verify',
    'and a signature that is not the IdP\'s is refused'
);

T::group('SamlProtocol: a LogoutResponse nobody asked for');

// The response to OUR LogoutRequest is matched against the id this session stored. A
// session that sent none has nothing to match, and php-saml would then skip the
// InResponseTo check -- so a signed response captured earlier could log out whoever
// it is shown to.
$savedGet = $_GET;
$_GET = ['SAMLResponse' => base64_encode(gzdeflate('<samlp:LogoutResponse/>')), 'Signature' => 'x'];
throws(
    fn() => $sloProtocol->processSlo(''),
    'never asked for',
    'a redirected LogoutResponse without a pending request is refused'
);
$_GET = $savedGet;

T::group('SamlProtocol: a signature lifted onto a message it never signed (wrapping)');

use RobRichards\XMLSecLibs\XMLSecurityDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey;

$wrapKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
openssl_pkey_export($wrapKey, $wrapPem);
openssl_x509_export(openssl_csr_sign(openssl_csr_new(['commonName' => 'idp'], $wrapKey), null, $wrapKey, 1), $wrapCert);

/** $xml with an enveloped signature by the test IdP key on its root, placed after its first child. */
function samlSign(string $xml, string $pem, string $cert): string
{
    $doc = new DOMDocument();
    $doc->loadXML($xml);
    $dsig = new XMLSecurityDSig();
    $dsig->setCanonicalMethod(XMLSecurityDSig::EXC_C14N);
    $dsig->addReference(
        $doc->documentElement,
        XMLSecurityDSig::SHA256,
        ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', XMLSecurityDSig::EXC_C14N],
        ['id_name' => 'ID', 'overwrite' => false]
    );
    $key = new XMLSecurityKey(XMLSecurityKey::RSA_SHA256, ['type' => 'private']);
    $key->loadKey($pem);
    $dsig->sign($key);
    $dsig->add509Cert($cert);
    $dsig->insertSignature($doc->documentElement, $doc->documentElement->firstChild->nextSibling);
    return $doc->saveXML($doc->documentElement);
}

$ns = "xmlns:samlp='urn:oasis:names:tc:SAML:2.0:protocol' xmlns:saml='urn:oasis:names:tc:SAML:2.0:assertion'";
// What any user of the IdP holds: an assertion it signed, out of their own login.
$lifted = samlSign(
    "<saml:Assertion xmlns:saml='urn:oasis:names:tc:SAML:2.0:assertion' ID='_a1' Version='2.0' "
    . "IssueInstant='2026-01-01T00:00:00Z'><saml:Issuer>https://idp.example</saml:Issuer>"
    . "<saml:Subject><saml:NameID>mallory</saml:NameID></saml:Subject></saml:Assertion>",
    $wrapPem,
    $wrapCert
);
$a = new DOMDocument();
$a->loadXML($lifted);
$sig = $a->getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'Signature')->item(0);
$sig->parentNode->removeChild($sig);
$forged = "<samlp:LogoutRequest {$ns} ID='_forged' Version='2.0' IssueInstant='2026-01-01T00:00:00Z'>"
    . "<saml:Issuer>https://idp.example</saml:Issuer>" . $a->saveXML($sig)
    . "<samlp:Extensions><x:w xmlns:x='urn:x'>" . $a->saveXML($a->documentElement) . "</x:w></samlp:Extensions>"
    . "<saml:NameID>admin</saml:NameID></samlp:LogoutRequest>";

// php-saml up to 4.5 verified that signature without asking what it covered; 4.6 checks
// it too. Our own check is what the refusal must not depend on, so it is tested on its
// own, and the whole path below accepts a refusal from either layer.
throws(
    fn() => SamlProtocol::assertSignatureCoversRoot($forged, '/samlp:LogoutRequest/ds:Signature', true),
    'covers another element',
    'our coverage check alone refuses the lifted signature'
);
$wrapProtocol = new SamlProtocol([
    'provider_name' => 'kc',
    'base_url' => 'https://fw.example',
    'idp_entity_id' => 'https://idp.example',
    'idp_sso_url' => 'https://idp.example/sso',
    'idp_x509' => $wrapCert,
]);
throwsOneOf(
    fn() => $wrapProtocol->processSloPost('', ['SAMLRequest' => base64_encode($forged)]),
    ['covers another element', 'signature does not verify'],
    'a LogoutRequest wrapped around a lifted signature is refused'
);

$genuine = samlSign(
    "<samlp:LogoutRequest {$ns} ID='_lr1' Version='2.0' IssueInstant='2026-01-01T00:00:00Z'>"
    . "<saml:Issuer>https://idp.example</saml:Issuer><saml:NameID>alice</saml:NameID></samlp:LogoutRequest>",
    $wrapPem,
    $wrapCert
);
nothrow(
    fn() => SamlProtocol::assertSignatureCoversRoot($genuine, '/samlp:LogoutRequest/ds:Signature', true),
    'a LogoutRequest the IdP signed itself passes'
);
$twice = str_replace('<saml:NameID>', "<samlp:Extensions><x:w xmlns:x='urn:x' ID='_lr1'/></samlp:Extensions><saml:NameID>", $genuine);
throws(
    fn() => SamlProtocol::assertSignatureCoversRoot($twice, '/samlp:LogoutRequest/ds:Signature', true),
    'more than one element',
    'and a second element carrying the signed id is refused'
);

T::group('SamlProtocol: a redirected LogoutRequest is accepted once');

if (!stateDirUsable()) {
    T::skip('LogoutRequest replay', 'state directory unavailable');
    return;
}
$onceProtocol = new SamlProtocol([
    'provider_name' => 'kc',
    'base_url' => 'https://fw.example',
    'sp_entity_id' => 'https://fw.example/api/sso/saml/metadata?provider=kc',
    'acs_url' => 'https://fw.example/api/sso/saml/acs?provider=kc',
    'idp_entity_id' => 'https://idp.example',
    'idp_sso_url' => 'https://idp.example/sso',
    'idp_x509' => $wrapCert,
]);
$savedGet = $_GET;
$savedServer = $_SERVER;
$_SERVER['HTTP_HOST'] = 'fw.example';
$_SERVER['HTTPS'] = 'on';
$_SERVER['REQUEST_URI'] = '/api/sso/saml/slo';
$redirected = function (string $id) use ($ns, $wrapPem): array {
    $xml = "<samlp:LogoutRequest {$ns} ID='{$id}' Version='2.0' IssueInstant='" . gmdate('Y-m-d\TH:i:s\Z') . "'>"
        . "<saml:Issuer>https://idp.example</saml:Issuer><saml:NameID>alice</saml:NameID></samlp:LogoutRequest>";
    $get = ['SAMLRequest' => base64_encode(gzdeflate($xml)), 'SigAlg' => 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'];
    openssl_sign(http_build_query($get), $signature, $wrapPem, OPENSSL_ALGO_SHA256);
    return $get + ['Signature' => base64_encode($signature)];
};
$id = '_lr' . bin2hex(random_bytes(8));
$_GET = $redirected($id);
$out = nothrow(fn() => $onceProtocol->processSlo(''), 'signed by the IdP, the first time');
eq('alice', $out['subject']['name_id'] ?? null, 'it names who to log out');
$_GET = $redirected($id);
throws(fn() => $onceProtocol->processSlo(''), 'replay detected', 'the same one again is refused');
$_GET = ['SAMLResponse' => base64_encode(gzdeflate('<samlp:LogoutResponse/>'))] + $redirected('_other');
throws(fn() => $onceProtocol->processSlo(''), 'in one message', 'and so is a response slipped in beside a request');
$_GET = $savedGet;
$_SERVER = $savedServer;
