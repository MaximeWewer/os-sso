<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/**
 * The provider requires a group and the IdP could not say which ones the user holds.
 *
 * Nobody gets in on that, but it is not a revocation either: nothing is disabled and no
 * open session is ended because an endpoint at the IdP was down for a minute.
 */
final class GroupsUnknown extends \RuntimeException
{
}
