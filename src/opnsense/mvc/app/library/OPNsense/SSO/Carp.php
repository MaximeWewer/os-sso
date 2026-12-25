<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/** The CARP role of this node, for the jobs only a master should run. */
final class Carp
{
    /** Whether any CARP address on this node is in BACKUP state. */
    public static function isBackup(): bool
    {
        $out = @shell_exec('/sbin/ifconfig -a 2>/dev/null');
        return is_string($out) && preg_match('/^\s*carp: BACKUP\b/m', $out) === 1;
    }
}
