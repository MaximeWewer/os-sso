#!/usr/local/bin/php
<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The OpenVPN device flow (VpnDeviceFlow), for auth-user-pass-verify.sh:
 *
 *   device_flow.php start <sid> <provider> <timeout>   prints the line the client shows
 *   device_flow.php poll <sid>                         waits for the answer (detached)
 */

require_once 'config.inc';
require_once 'util.inc';

use OPNsense\SSO\VpnDeviceFlow;

$mode = $argv[1] ?? '';
try {
    if ($mode === 'start' && count($argv) === 5) {
        echo (new VpnDeviceFlow())->start($argv[2], $argv[3], (int)$argv[4]) . "\n";
        exit(0);
    }
    if ($mode === 'poll' && count($argv) === 3) {
        exit((new VpnDeviceFlow())->poll($argv[2]) ? 0 : 1);
    }
} catch (\Throwable $e) {
    \OPNsense\SSO\Syslog::write(LOG_WARNING, 'os-sso vpn device flow: ' . $e->getMessage());
    fwrite(STDERR, 'os-sso vpn device flow: ' . $e->getMessage() . "\n");
    exit(1);
}
fwrite(STDERR, "usage: device_flow.php start <sid> <provider> <timeout> | poll <sid>\n");
exit(1);
