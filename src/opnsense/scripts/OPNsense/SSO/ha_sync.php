#!/usr/local/bin/php
<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Push the users and groups os-sso just changed to the HA peer, once the burst of
 * changes they belong to has ended. Started in the background by HaSync::changed()
 * through the "sso ha_sync" configd action; a second start while one runs leaves, as
 * the running one pushes the newer change too.
 */

require_once 'config.inc';
require_once 'util.inc';

use OPNsense\SSO\HaSync;

echo HaSync::run() . "\n";
