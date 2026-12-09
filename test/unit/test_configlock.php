<?php

/**
 * ConfigLock: os-sso's writes hold core's own config lock from reload to save.
 */

use OPNsense\Core\Config;
use OPNsense\SSO\ConfigLock;

T::group("ConfigLock: core's config lock is held from reload to save");

if (!stateDirUsable()) {
    T::skip('the group', 'needs a writable /var/db/os-sso');
} else {
    Config::useTree(new SimpleXMLElement('<opnsense><system/></opnsense>'));
    $inside = ConfigLock::with(fn() => Config::$locked);
    truthy($inside, 'the callback runs under core\'s lock, which GUI writers take too');
    falsy(Config::$locked, 'and it is given back afterwards');

    ConfigLock::with(fn() => Config::getInstance()->save());
    eq(1, Config::$lockedSaves, 'a save inside it is made under the lock');

    throws(fn() => ConfigLock::with(function () {
        throw new RuntimeException('boom');
    }), 'boom', 'a callback that throws');
    falsy(Config::$locked, 'still gives the lock back');

    Config::useTree(new SimpleXMLElement('<opnsense><system/></opnsense>'));
    ConfigLock::with(fn() => Config::getInstance()->save());
    ConfigLock::with(fn() => Config::$locked);
    truthy(Config::$reloads >= 2, 'every entry reloads config.xml under the lock, a save before it or not');
}
