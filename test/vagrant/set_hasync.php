<?php

/*
 * Lab helper: point core's HA sync at a peer, or clear it. Run inside the VM as root:
 *   php set_hasync.php http://10.0.2.2:18089/ users hauser secret
 *   php set_hasync.php ''                       # no peer again
 * The lab has no second firewall: the e2e suites point it at a stand-in peer on the
 * host (test/e2e/lib/fake_ha_peer.py) that records what it is sent.
 */
require_once('util.inc');
require_once('script/load_phalcon.php');

use OPNsense\Core\Config;

[, $peer, $items, $user, $password] = array_pad($argv, 5, '');
$cfg = Config::getInstance()->object();
$ha = $cfg->hasync ?? $cfg->addChild('hasync');
foreach (['synchronizetoip' => $peer, 'syncitems' => $items, 'username' => $user, 'password' => $password] as $key => $value) {
    $ha->$key = $value;
}
Config::getInstance()->save();
echo "hasync: peer='$peer' items='$items'\n";
