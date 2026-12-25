<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Make every recorded session due for revalidation now, as if its interval had passed:
 * the e2e cannot wait the minutes the shortest interval takes.
 *
 * usage (root): php age_revalidation.php
 */

$aged = 0;
foreach (glob('/var/db/os-sso/sessions/*.json') ?: [] as $file) {
    $entry = json_decode((string)file_get_contents($file), true);
    if (is_array($entry) && isset($entry['refresh'])) {
        $entry['refresh']['checked'] = 0;
        file_put_contents($file, json_encode($entry), LOCK_EX);
        $aged++;
    }
}
echo "aged {$aged}\n";
