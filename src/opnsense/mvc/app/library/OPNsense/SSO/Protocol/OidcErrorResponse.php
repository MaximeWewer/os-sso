<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO\Protocol;

/**
 * An IdP endpoint answered with an OAuth error (RFC 6749 section 5.2), as opposed to not
 * answering at all. The difference matters to a session revalidation: "invalid_grant"
 * means the IdP no longer stands behind the session, while a timeout says nothing
 * about the session.
 */
final class OidcErrorResponse extends \RuntimeException
{
    public function __construct(string $message, public readonly string $error)
    {
        parent::__construct($message);
    }
}
