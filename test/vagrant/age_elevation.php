<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Lab helper: make every elevation of one account end now, as if its time had run out:
 * the e2e cannot wait the minutes the shortest elevation lasts.
 *   php age_elevation.php kctest
 */
require_once('util.inc');
require_once('script/load_phalcon.php');

use OPNsense\Core\Config;
use OPNsense\SSO\AccountStamps;
use OPNsense\SSO\Elevation;
use OPNsense\SSO\LocalAccountWriter;

$node = (new LocalAccountWriter())->findByName($argv[1] ?? '');
if ($node === null) {
    fwrite(STDERR, "no such account\n");
    exit(1);
}
$aged = 0;
foreach (AccountStamps::values($node, Elevation::FIELD) as $value) {
    [$group] = explode('|', $value, 2);
    AccountStamps::remove($node, Elevation::FIELD, $value);
    AccountStamps::add($node, Elevation::FIELD, $group . '|1');
    $aged++;
}
Config::getInstance()->save();
echo "aged {$aged}\n";
