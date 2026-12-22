<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\SSO\Scim\ScimUsers;

/**
 * Mark the accounts SCIM already deactivated as SCIM's to reactivate.
 *
 * SCIM now only re-enables an account it (or the login path) disabled itself, so an
 * administrator's own disable is no longer undone by the next directory sync. The
 * disables made before cannot be told apart and keep the behaviour they had.
 * run_migrations.php saves config.xml.
 */
class M1_0_10 extends BaseModelMigration
{
    public function run($model)
    {
        ScimUsers::stampLegacyDisables();
        parent::run($model);
    }
}
