<?php

/*
 * Lab helper: print "key:secret" of a fresh API key for a local account, creating the
 * account first (no group, no privilege) when it does not exist. The e2e suites use a
 * root key to drive the API, and a key of a bare account to check the ACL refuses it.
 *
 *   php api_key.php root
 *   php api_key.php apiprobe
 *
 * Run as root inside the VM.
 */
require_once('util.inc');
require_once('script/load_phalcon.php');

use OPNsense\Auth\User;
use OPNsense\Core\Config;

$name = (string)($argv[1] ?? 'root');
if (!preg_match('/^[a-z0-9_.-]{1,32}$/', $name)) {
    fwrite(STDERR, "usage: api_key.php <user>\n");
    exit(1);
}

$model = new User();
$found = null;
foreach ($model->user->iterateItems() as $node) {
    if ((string)$node->name === $name) {
        $found = $node;
        break;
    }
}
if ($found === null) {
    $found = $model->user->Add();
    $found->name = $name;
    $found->descr = 'os-sso lab API probe';
    $found->scrambled_password = '1';
    $found->password = '*';
}
$key = $found->apikeys->add();
$model->serializeToConfig(false, true);
Config::getInstance()->save();
echo $key['key'] . ':' . $key['secret'] . "\n";
