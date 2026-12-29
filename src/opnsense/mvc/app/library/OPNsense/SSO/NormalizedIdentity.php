<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/**
 * Protocol-neutral identity produced by OidcProtocol / SamlProtocol and consumed
 * by the shared core (IdentityMapper, GroupMapper, SessionEstablisher).
 *
 * This is the ONLY contract the core depends on: protocols differ wildly, the
 * core must not. Nothing here is trusted for authorization on its own -- the
 * mappers decide what a local username and groups become.
 */
final class NormalizedIdentity
{
    /** @var string subject identifier as asserted by the IdP (OIDC `sub` / SAML NameID) */
    public string $subject = '';

    /** @var string the claim/attribute chosen as username source (may be empty) */
    public string $username = '';

    /** @var string email if asserted (fallback match key) */
    public string $email = '';

    /** @var bool whether the IdP asserts the email is verified (OIDC email_verified) */
    public bool $emailVerified = false;

    /**
     * @var bool the username IS the email address, and the IdP does not vouch for it: a
     *           value the user may have typed, which must not find or name an account
     */
    public bool $usernameUnverified = false;

    /** @var string human display name if asserted */
    public string $displayName = '';

    /** @var string[] raw group / role values as asserted by the IdP (pre-mapping) */
    public array $groups = [];

    /**
     * @var bool the IdP was asked for the groups and could not say (userinfo or Graph down):
     *           an empty $groups then means "unknown", and takes nothing away from anyone
     */
    public bool $groupsUnknown = false;

    /** @var array<string,mixed> all raw claims/attributes, for debugging and custom mapping */
    public array $raw = [];

    /** @var string code of the auth server (authserver name) that produced this identity */
    public string $authServer = '';

    public function __construct(string $authServer)
    {
        $this->authServer = $authServer;
    }

    /**
     * The IdP's subject, refused unless it is stored exactly as it is looked up.
     *
     * A binding is written to config.xml trimmed and stripped of what XML cannot hold,
     * and looked up with the subject as asserted. A subject with edge whitespace, a
     * control character or invalid UTF-8 therefore never found its own binding again --
     * and fell through to the username or email match -- while two different subjects
     * could be written as the same one. No IdP issues such a subject on purpose.
     */
    public static function subject(string $value): string
    {
        if (
            $value !== trim($value)
            || preg_match('/[\x00-\x1f\x7f]/', $value)
            || !mb_check_encoding($value, 'UTF-8')
        ) {
            throw new \RuntimeException(
                'SSO: the subject identifier has edge whitespace, control characters or invalid UTF-8'
            );
        }
        return $value;
    }
}
