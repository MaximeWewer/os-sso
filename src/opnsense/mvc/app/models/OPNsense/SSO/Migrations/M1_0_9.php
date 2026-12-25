<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Core\Config;
use OPNsense\SSO\AccountStamps;
use OPNsense\SSO\LocalAccountWriter;

/**
 * Tie each account record to the account's uuid as well as its uid.
 *
 * Core gives a new account the lowest free uid, so a deleted SSO account's record used
 * to pass, by uid alone, to the next account created by hand -- binding and ownership
 * included. Records now name their account; the ones written before are tied to the
 * account holding their uid today, and those of deleted accounts are dropped.
 *
 * Whether a record already passed to a new account cannot be told from the
 * configuration. An account os-sso owns that has a usable local password is the
 * likeliest sign, so those are logged for the operator to check.
 * run_migrations.php saves config.xml.
 */
class M1_0_9 extends BaseModelMigration
{
    public function run($model)
    {
        $writer = new LocalAccountWriter();
        AccountStamps::prune();
        AccountStamps::claimLegacy();
        foreach (Config::getInstance()->object()->system->user ?? [] as $user) {
            if (AccountStamps::value($user, 'sso_owned') !== '' && $writer->hasUsableLocalPassword($user)) {
                \OPNsense\SSO\Syslog::write(LOG_WARNING, sprintf(
                    "os-sso: account '%s' is recorded as created by SSO but has a local password; if it was "
                    . 'created by hand after an SSO account was deleted, it may have inherited that account\'s '
                    . 'IdP binding: check it in System > Access > Users and System > Access > SSO Diagnostics',
                    (string)$user->name
                ));
            }
        }
        parent::run($model);
    }
}
