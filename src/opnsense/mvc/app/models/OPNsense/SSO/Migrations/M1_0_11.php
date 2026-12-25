<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\SSO\AccountStamps;
use OPNsense\SSO\Scim\ScimGroups;

/**
 * Give os-sso's records the shape core's HA sync carries: a uuid on each account
 * record, so the peer replaces it instead of merging into it, and the provenance of
 * SCIM groups in child elements, since attributes alone do not survive the trip.
 * run_migrations.php saves config.xml.
 */
class M1_0_11 extends BaseModelMigration
{
    public function run($model)
    {
        AccountStamps::normalize();
        ScimGroups::normalizeRecords();
        parent::run($model);
    }
}
