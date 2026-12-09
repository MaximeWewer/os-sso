<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO\Migrations;

use OPNsense\Base\BaseModelMigration;
use OPNsense\Core\Config;

/**
 * Grant page-system-sso-logout wherever core's page-system-login-logout is held.
 *
 * Menu.xml points Lobby > Logout at /api/sso/logout, which only page-system-sso-logout
 * matches, so without this every group and account that could see Logout before the
 * upgrade (short of page-all) would lose it. The privilege grants nothing beyond the
 * menu item. Groups and accounts both carry a <priv> list; the new privilege is added
 * to the element that already holds the core one. run_migrations.php saves config.xml.
 */
class M1_0_8 extends BaseModelMigration
{
    public const CORE_PRIV = 'page-system-login-logout';
    public const SSO_PRIV = 'page-system-sso-logout';

    public function run($model)
    {
        $system = Config::getInstance()->object()->system ?? null;
        if ($system !== null) {
            foreach ([$system->group ?? [], $system->user ?? []] as $nodes) {
                foreach ($nodes as $node) {
                    self::grant($node);
                }
            }
        }
        parent::run($model);
    }

    /** Add SSO_PRIV next to CORE_PRIV on $node; true when something changed. */
    public static function grant(\SimpleXMLElement $node): bool
    {
        $holder = null;
        foreach ($node->priv as $priv) {
            $list = array_map('trim', explode(',', (string)$priv));
            if (in_array(self::SSO_PRIV, $list, true)) {
                return false;
            }
            if ($holder === null && in_array(self::CORE_PRIV, $list, true)) {
                $holder = $priv;
            }
        }
        if ($holder === null) {
            return false;
        }
        $holder[0] = rtrim((string)$holder, ', ') . ',' . self::SSO_PRIV;
        return true;
    }
}
