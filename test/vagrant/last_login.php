<?php

/*
 * Lab helper: print "<uuid> <last login epoch>" for a local account, as os-sso's
 * LastLogin records it; with a second argument, first move that login back by so many
 * days -- how a suite stands in for a month of nobody signing in.
 *
 *   php last_login.php kctest
 *   php last_login.php kctest 31
 *
 * Run as root inside the VM.
 */
require_once('util.inc');
require_once('script/load_phalcon.php');

use OPNsense\Core\Config;
use OPNsense\SSO\LastLogin;
use OPNsense\SSO\StateDir;

$name = (string)($argv[1] ?? '');
foreach (Config::getInstance()->object()->system->user as $user) {
    if ((string)$user->name !== $name) {
        continue;
    }
    $key = LastLogin::key($user);
    if (isset($argv[2])) {
        $file = StateDir::path('run') . '/last-login.json';
        $all = json_decode((string)@file_get_contents($file), true) ?: [];
        $all[$key] = time() - (int)$argv[2] * 86400;
        file_put_contents($file, json_encode($all), LOCK_EX);
    }
    echo $key . ' ' . (LastLogin::of($user) ?? 0) . "\n";
    exit(0);
}
fwrite(STDERR, "no account named '$name'\n");
exit(1);
