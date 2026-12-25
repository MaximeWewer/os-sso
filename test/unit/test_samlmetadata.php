<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use OneLogin\Saml2\Utils;
use OPNsense\SSO\Protocol\SamlProtocol;

T::group('SAML: signed SP metadata');

$spKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
$csr = openssl_csr_new(['commonName' => 'fw.example'], $spKey, ['digest_alg' => 'sha256']);
openssl_x509_export(openssl_csr_sign($csr, null, $spKey, 365, ['digest_alg' => 'sha256']), $spCert);
openssl_pkey_export($spKey, $spKeyPem);

$base = [
    'provider_name' => 'kc',
    'base_url' => 'https://fw.example',
    'sp_entity_id' => 'https://fw.example/api/sso/saml/metadata?provider=kc',
    'acs_url' => 'https://fw.example/api/sso/saml/acs?provider=kc',
    'idp_entity_id' => 'https://idp.example',
    'idp_sso_url' => 'https://idp.example/sso',
    'idp_x509' => $spCert,
    'sp_cert' => $spCert,
    'sp_key' => $spKeyPem,
];

$plain = (new SamlProtocol($base))->metadata();
falsy(str_contains($plain, 'SignatureValue'), 'metadata is unsigned by default');

$signed = (new SamlProtocol($base + ['sign_metadata' => true]))->metadata();
truthy(str_contains($signed, 'SignatureValue'), 'with the option, the document carries a signature');
truthy(Utils::validateSign($signed, $spCert), 'and it verifies against the SP certificate');
truthy(str_contains($signed, 'xmlenc#sha256'), 'with a SHA-256 digest, not php-saml\'s SHA-1 default');
// validateSign() throws on a broken reference rather than returning false.
$verifies = function (string $xml) use ($spCert): bool {
    try {
        return Utils::validateSign($xml, $spCert);
    } catch (\Throwable $e) {
        return false;
    }
};
falsy(
    $verifies(str_replace('https://fw.example/api/sso/saml/acs', 'https://evil.example/acs', $signed)),
    'a tampered document no longer verifies'
);

$noKey = $base;
unset($noKey['sp_key']);
throws(
    fn() => (new SamlProtocol($noKey + ['sign_metadata' => true]))->metadata(),
    'requires an SP certificate and private key',
    'asking for a signature without the SP key says why'
);

T::group('SAML: a pinned metadata signature must cover the whole document');

use RobRichards\XMLSecLibs\XMLSecurityDSig as MdDSig;
use RobRichards\XMLSecLibs\XMLSecurityKey as MdKey;

$mdKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
openssl_pkey_export($mdKey, $mdPem);
openssl_x509_export(openssl_csr_sign(openssl_csr_new(['commonName' => 'fed'], $mdKey), null, $mdKey, 1), $mdCert);
$mdNs = "xmlns:md='urn:oasis:names:tc:SAML:2.0:metadata' xmlns:ds='http://www.w3.org/2000/09/xmldsig#'";
$descriptor = fn(string $id, string $sso) => "<md:EntityDescriptor {$mdNs} ID='{$id}' entityID='https://idp.example'>"
    . "<md:IDPSSODescriptor protocolSupportEnumeration='urn:oasis:names:tc:SAML:2.0:protocol'>"
    . "<md:SingleSignOnService Binding='urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect' Location='{$sso}'/>"
    . "</md:IDPSSODescriptor></md:EntityDescriptor>";

$doc = new DOMDocument();
$doc->loadXML($descriptor('_real', 'https://idp.example/sso'));
$dsig = new MdDSig();
$dsig->setCanonicalMethod(MdDSig::EXC_C14N);
$dsig->addReference(
    $doc->documentElement,
    MdDSig::SHA256,
    ['http://www.w3.org/2000/09/xmldsig#enveloped-signature', MdDSig::EXC_C14N],
    ['id_name' => 'ID', 'overwrite' => false]
);
$k = new MdKey(MdKey::RSA_SHA256, ['type' => 'private']);
$k->loadKey($mdPem);
$dsig->sign($k);
$dsig->insertSignature($doc->documentElement, $doc->documentElement->firstChild);
$signed = $doc->saveXML($doc->documentElement);

$assertSigned = new ReflectionMethod(OPNsense\SSO\SamlMetadata::class, 'assertSigned');
nothrow(fn() => $assertSigned->invoke(null, $signed, $mdCert), 'the genuine signed descriptor passes');

// The genuine descriptor, its signature lifted onto a forged aggregate whose first
// entry -- the one the parser reads -- names the attacker's endpoint.
$doc->documentElement->removeChild($sig = $doc->getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'Signature')->item(0));
$forged = "<md:EntitiesDescriptor {$mdNs}>" . $doc->saveXML($sig)
    . $descriptor('_evil', 'https://evil.example/sso')
    . "<md:Extensions><x:w xmlns:x='urn:x'>" . $doc->saveXML($doc->documentElement) . "</x:w></md:Extensions>"
    . "</md:EntitiesDescriptor>";
// Refused by our coverage check, or by php-saml 4.6+ before it gets there.
throws(
    fn() => OPNsense\SSO\Protocol\SamlProtocol::assertSignatureCoversRoot($forged, '/md:EntitiesDescriptor/ds:Signature', false),
    'covers another element',
    'our coverage check alone refuses the lifted signature'
);
throwsOneOf(
    fn() => $assertSigned->invoke(null, $forged, $mdCert),
    ['covers another element', 'not signed', 'does not verify'],
    'a forged aggregate around a lifted signature is refused'
);
