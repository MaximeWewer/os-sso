<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Lab helper: make every exchanged API key of one account end now, and optionally rename
 * the account first, as an administrator would between the exchange and the end.
 *   php age_api_keys.php jwtuser [new-name]
 */
require_once('util.inc');
require_once('script/load_phalcon.php');

use OPNsense\Core\Config;
use OPNsense\SSO\AccountStamps;
use OPNsense\SSO\ApiKeyRecords;
use OPNsense\SSO\LocalAccountWriter;

$node = (new LocalAccountWriter())->findByName($argv[1] ?? '');
if ($node === null) {
    fwrite(STDERR, "no such account\n");
    exit(1);
}
$aged = 0;
foreach (AccountStamps::values($node, ApiKeyRecords::FIELD) as $value) {
    [$key, , $provider] = explode('|', $value, 3);
    AccountStamps::remove($node, ApiKeyRecords::FIELD, $value);
    AccountStamps::add($node, ApiKeyRecords::FIELD, $key . '|1|' . $provider);
    $aged++;
}
if (!empty($argv[2])) {
    $node->name = $argv[2];
}
Config::getInstance()->save();
echo "aged {$aged}\n";
