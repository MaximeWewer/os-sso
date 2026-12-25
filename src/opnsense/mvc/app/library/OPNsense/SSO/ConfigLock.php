<?php

namespace OPNsense\SSO;

use OPNsense\Core\Config;

/**
 * Run a read-modify-write of config.xml with nobody else writing it in between.
 *
 * Two locks, taken in this order and never the other way round:
 *
 *  - os-sso's own (a file in its state directory), which serialises os-sso's writers
 *    -- concurrent logins, SCIM calls, the sweeper -- even across a save, so two of
 *    them can never hand out the same uid;
 *  - core's (Config::lock(), an exclusive flock on config.xml itself), which is what
 *    the GUI's own writers take before they reload and save. With only the first, a
 *    GUI save landing between os-sso's reload and its save was silently overwritten
 *    -- or os-sso's change was, the other way round.
 *
 * Core's lock blocks other writers only: a reader that finds it taken reads the file
 * anyway, as long as it holds valid XML (Config::loadFromStream()), so the configd
 * actions os-sso runs while holding it -- "auth user changed", "auth sync user|group",
 * "captiveportal disconnect", "sso vpn_kill" -- do not wait on it. Config::save()
 * gives core's lock up as it writes: anything changed after a save is unprotected
 * until the next with(), so a callback saves once, at the end.
 *
 * A callback that changed config.xml hands it to HaSync, which carries users and groups
 * to the HA peer when the operator synchronises them.
 */
final class ConfigLock
{
    /** @var string|null test seam: the file whose change starts an HA sync */
    public static ?string $configFile = null;

    public static function with(callable $fn)
    {
        // A change os-sso makes is one the HA peer must hear about (HaSync).
        $configFile = self::$configFile ?? '/conf/config.xml';
        $before = @md5_file($configFile);
        try {
            return self::locked($fn);
        } finally {
            clearstatcache(true, $configFile);
            if ($before !== false && @md5_file($configFile) !== $before) {
                HaSync::changed();
            }
        }
    }

    private static function locked(callable $fn)
    {
        $lock = StateDir::path('run') . '/config.lock';
        $fp = @fopen($lock, 'c');
        if ($fp === false) {
            throw new \RuntimeException('SSO: cannot open the config lock; refusing to proceed unserialized');
        }
        @chmod($lock, 0600);
        try {
            if (!flock($fp, LOCK_EX)) {
                throw new \RuntimeException('SSO: cannot acquire the config lock; refusing to proceed unserialized');
            }
            $config = Config::getInstance();
            // A fresh handle first: an earlier save in this process leaves core thinking
            // it still holds its lock, and lock() would then skip the reload.
            $config->forceReload();
            // Exclusive, then reloaded under it: what the callback reads is what is on
            // disk, and stays so until it saves.
            $config->lock();
            try {
                return $fn();
            } finally {
                Config::getInstance()->unlock();
            }
        } finally {
            flock($fp, LOCK_UN);
            fclose($fp);
        }
    }
}
