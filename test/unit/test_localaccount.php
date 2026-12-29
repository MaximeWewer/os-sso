<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use OPNsense\SSO\AccountStamps;
use OPNsense\SSO\LocalAccount;
use OPNsense\SSO\LocalAccountWriter;
use OPNsense\SSO\Test\Tree;

$writer = new LocalAccountWriter();

T::group('LocalAccountWriter: username validation');

foreach (['alice', 'a.b_c-d', 'A1', 'first last', str_repeat('x', 64), 'alice@corp.example', 'a.b+c%d@sub.corp.example'] as $ok) {
    nothrow(fn() => $writer->assertValidUsername($ok), 'accepts ' . json_encode($ok));
}
foreach ([
    '' => 'empty',
    ' alice' => 'leading space',
    'alice ' => 'trailing space',
    'a  b' => 'double interior space',
    'al/ice' => 'slash',
    'al:ice' => 'colon',
    'al<ice' => 'angle bracket',
    "al\nice" => 'newline',
    "al\0ice" => 'NUL',
    'root@example' => 'an address without a domain',
    'a@b@corp.example' => 'two at signs',
    'a b@corp.example' => 'a space in an address',
    "alice@corp.example\n" => 'an address and a newline',
    "alice\n" => 'a trailing newline',
    str_repeat('x', 250) . '@corp.example' => 'an address too long',
    'utilisateur' . chr(233) => 'non-ASCII byte',
    str_repeat('x', 65) => 'too long',
] as $bad => $why) {
    throws(fn() => $writer->assertValidUsername($bad), 'not a valid local', "refuses {$why}");
}

T::group('LocalAccountWriter: who owns an account');

// The distinction the audit turned on: "no local password" is NOT "os-sso owns this".
// A scrambled password is the WebGUI's own checkbox, used for LDAP-backed accounts --
// administrators included -- and reading it as ownership let those be bound to.
$root = Tree::build([
    ['name' => 'ldapadmin', 'uid' => '2100', 'password' => '*', 'scrambled_password' => '1'],
    ['name' => 'ssologin', 'uid' => '2101', 'scrambled_password' => '1', 'sso_subject' => 'kc|abc'],
    ['name' => 'scimmade', 'uid' => '2102', 'scrambled_password' => '1', 'scim_ref' => 'kc|ext1'],
    ['name' => 'ssomade', 'uid' => '2103', 'scrambled_password' => '1', 'sso_owned' => '1'],
    ['name' => 'scim-no-id', 'uid' => '2108', 'scrambled_password' => '1', 'scim_provider' => 'kc'],
    ['name' => 'human', 'uid' => '2104', 'password' => '$2y$10$abcdefghijklmnopqrstuv'],
    ['name' => 'locked', 'uid' => '2105', 'password' => '*'],
    ['name' => 'banged', 'uid' => '2106', 'password' => '!locked'],
    ['name' => 'nopass', 'uid' => '2107'],
]);

falsy($writer->isSsoManaged(Tree::user($root, 'ldapadmin')), 'a scrambled password alone is not ownership');
truthy($writer->isSsoManaged(Tree::user($root, 'ssologin')), 'an sso_subject stamp is ownership');
truthy($writer->isSsoManaged(Tree::user($root, 'scimmade')), 'a scim_ref stamp is ownership');
truthy($writer->isSsoManaged(Tree::user($root, 'ssomade')), 'the sso_owned marker is ownership');
truthy($writer->isSsoManaged(Tree::user($root, 'scim-no-id')), 'a SCIM provider stamp is ownership');
falsy($writer->isSsoManaged(Tree::user($root, 'human')), 'a password account is not ours');

T::group('LocalAccountWriter: which accounts can be bound at all');

falsy($writer->hasUsableLocalPassword(Tree::user($root, 'ldapadmin')), 'scrambled means no usable password');
truthy($writer->hasUsableLocalPassword(Tree::user($root, 'human')), 'a hash means a usable password');
falsy($writer->hasUsableLocalPassword(Tree::user($root, 'locked')), '"*" is not a usable password');
falsy($writer->hasUsableLocalPassword(Tree::user($root, 'banged')), 'a "!" prefix is not usable');
falsy($writer->hasUsableLocalPassword(Tree::user($root, 'nopass')), 'no password element is not usable');

T::group('LocalAccountWriter: create() shapes an IdP-only account');

$root = Tree::build();
$node = $writer->create([
    'name' => 'newbie',
    'descr' => 'New Bie',
    'email' => 'n@example.com',
    'comment' => 'made by a test',
    'sso_subject' => 'kc|sub-1',
]);
eq('newbie', (string)$node->name, 'the name is set');
eq('New Bie', (string)$node->descr, 'the description is set');
eq('*', (string)$node->password, 'the password is locked out');
eq('1', (string)$node->scrambled_password, 'local database login is prevented');
eq('1', AccountStamps::value($node, 'sso_owned'), 'the ownership marker is written');
eq('0', (string)$node->disabled, 'the account is enabled');
eq('user', (string)$node->scope, 'the scope is user, never system');
eq('2000', (string)$node->uid, 'the uid comes from nextuid');
eq('2001', (string)$root->system->nextuid, 'nextuid is advanced');
truthy($writer->isSsoManaged($node), 'a freshly created account is ours');

// Even with no stamp to record -- an identity carrying no subject, or SCIM with no
// externalId -- the account must still come out owned, or it drops off /Users entirely.
$bare = $writer->create(['name' => 'stampless']);
eq('1', AccountStamps::value($bare, 'sso_owned'), 'an account with no stamp is still marked owned');
truthy($writer->isSsoManaged($bare), 'and still reads as ours');
eq('stampless', (string)$bare->descr, 'the description falls back to the username');

$disabled = $writer->create(['name' => 'inactive', 'disabled' => true]);
eq('1', (string)$disabled->disabled, 'create() can make a disabled account');

throws(fn() => $writer->create(['name' => 'bad name!']), 'not a valid local', 'create() validates the name');

// Core's user model keys every account on a uuid attribute. Without one it invents a
// new id on each load, and the account can be listed but not opened or deleted (#8).
$uuidV4 = '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/D';
truthy(
    preg_match($uuidV4, (string)$node->attributes()['uuid']) === 1,
    'create() gives the account a persistent v4 uuid'
);
truthy(
    (string)$node->attributes()['uuid'] !== (string)$bare->attributes()['uuid'],
    'each account gets its own uuid'
);

T::group('LocalAccountWriter: ensureUuid() repairs, never replaces');

$root = Tree::build([['name' => 'old', 'uid' => '2000']]);
$old = Tree::user($root, 'old');
truthy(LocalAccountWriter::ensureUuid($old), 'a uuid is added where there was none');
$kept = (string)$old->attributes()['uuid'];
falsy(LocalAccountWriter::ensureUuid($old), 'a second call reports nothing to do');
eq($kept, (string)$old->attributes()['uuid'], 'and the existing uuid is kept');

T::group('Migration 1.0.4: os-sso accounts created without a uuid get one');

require_once dirname(__DIR__, 2) . '/src/opnsense/mvc/app/models/OPNsense/SSO/Migrations/M1_0_4.php';
$root = Tree::build([
    ['name' => 'ssouser', 'uid' => '2000', 'sso_owned' => '1'],
    ['name' => 'scimuser', 'uid' => '2001', 'scim_ref' => 'kc|ext-1'],
    ['name' => 'localadmin', 'uid' => '2002', 'password' => '$2y$10$abcdefghijklmnopqrstuv'],
]);
(new \OPNsense\SSO\Migrations\M1_0_4())->run(null);
truthy(
    preg_match($uuidV4, (string)Tree::user($root, 'ssouser')->attributes()['uuid']) === 1,
    'an account os-sso created gets a uuid'
);
truthy(
    preg_match($uuidV4, (string)Tree::user($root, 'scimuser')->attributes()['uuid']) === 1,
    'so does one SCIM provisioned'
);
eq('', (string)(Tree::user($root, 'localadmin')->attributes()['uuid'] ?? ''), 'a local account is left alone');

T::group('LocalAccountWriter: field writes');

$root = Tree::build([['name' => 'alice', 'uid' => '2100', 'email' => 'old@example.com']]);
$alice = Tree::user($root, 'alice');

truthy($writer->setField($alice, 'email', 'new@example.com'), 'changing a field reports a change');
eq('new@example.com', (string)$alice->email, 'the new value is stored');
falsy($writer->setField($alice, 'email', 'new@example.com'), 'rewriting the same value reports no change');
truthy($writer->setField($alice, 'email', ''), 'clearing a field reports a change');
eq('', (string)($alice->email ?? ''), 'the field is gone');

// stampOnce is what makes a binding permanent: it must never overwrite.
truthy($writer->stampOnce($alice, 'sso_subject', 'kc|first'), 'the first stamp is written');
eq('kc|first', AccountStamps::value($alice, 'sso_subject'), 'and holds the value');
falsy($writer->stampOnce($alice, 'sso_subject', 'kc|second'), 'a second stamp is refused');
eq('kc|first', AccountStamps::value($alice, 'sso_subject'), 'the original stamp survives');
falsy($writer->stampOnce($alice, 'scim_ref', ''), 'an empty stamp is a no-op');

truthy($writer->setDisabled($alice, true), 'disabling reports a change');
eq('1', (string)$alice->disabled, 'the account is disabled');
falsy($writer->setDisabled($alice, true), 'disabling twice reports no change');
truthy($writer->setDisabled($alice, false), 'enabling reports a change');

// XML-special characters have to survive a round trip through addChild.
$writer->setField($alice, 'descr', 'Smith & Sons <ops> "x"');
eq('Smith & Sons <ops> "x"', (string)$alice->descr, 'XML metacharacters round-trip intact');

T::group('LocalAccountWriter: what may reach config.xml');

// A display name is self-service at most directories, and config.xml is re-parsed on
// every load: a control character or a broken UTF-8 sequence written verbatim makes the
// whole file unreadable, which is a good deal worse than a mangled description.
$root = Tree::build([]);
$node = $writer->create([
    'name' => 'alice',
    'descr' => "Ali\x0Bce\x01 \xC3\x28 Smith",
    'email' => "a\x00b@example.com",
    'sso_subject' => "kc|sub\x07-1",
]);
$descr = (string)$node->descr;
falsy(preg_match('/[\x00-\x08\x0B\x0C\x0E-\x1F]/', $descr), 'no control character survives in the display name');
truthy(mb_check_encoding($descr, 'UTF-8'), 'and what is left is valid UTF-8');
eq('ab@example.com', (string)$node->email, 'control characters are dropped from the email');
eq('kc|sub-1', AccountStamps::value($node, 'sso_subject'), 'and from the subject stamp');

truthy($writer->setField($node, 'descr', "line\tone\nline two"), 'a change is still reported');
eq("line\tone\nline two", (string)$node->descr, 'tab and newline are valid XML characters and survive');

$reparsed = @simplexml_load_string((string)$root->asXML());
truthy($reparsed !== false, 'the document still parses after all of it');

T::group('LocalAccount: disabled and expired accounts are refused');

$root = Tree::build([
    ['name' => 'fine', 'uid' => '2100'],
    ['name' => 'off', 'uid' => '2101', 'disabled' => '1'],
    ['name' => 'stale', 'uid' => '2102', 'expires' => date('m/d/Y', strtotime('-10 days'))],
    ['name' => 'future', 'uid' => '2103', 'expires' => date('m/d/Y', strtotime('+10 days'))],
]);

truthy(LocalAccount::isUsable(Tree::user($root, 'fine')), 'an ordinary account is usable');
falsy(LocalAccount::isUsable(Tree::user($root, 'off')), 'a disabled account is not');
falsy(LocalAccount::isUsable(Tree::user($root, 'stale')), 'an expired account is not');
truthy(LocalAccount::isUsable(Tree::user($root, 'future')), 'a future expiry is still usable');
throws(
    fn() => LocalAccount::assertUsable(Tree::user($root, 'off')),
    'disabled or expired',
    'assertUsable explains itself'
);

T::group('SessionRegistry: what a sweep ends');

if (!stateDirUsable()) {
    T::skip('the sweep cases', 'needs a writable /var/db/os-sso');
} else {
    $dir = \OPNsense\SSO\StateDir::path('sessions');
    foreach (glob($dir . '/*.json') ?: [] as $stale) {
        unlink($stale);
    }
    Tree::build([
        ['name' => 'live', 'uid' => '2100', 'scrambled_password' => '1'],
        ['name' => 'revoked', 'uid' => '2101', 'scrambled_password' => '1', 'disabled' => '1'],
    ]);

    /** Write a registry record by hand, the way a login would. */
    $record = function (array $entry) use ($dir) {
        $file = $dir . '/' . hash('sha256', json_encode($entry) . random_bytes(8)) . '.json';
        file_put_contents($file, json_encode($entry));
        return $file;
    };

    // A portal grant and a VPN grant have no PHP session behind them, so the old sweep
    // (which ended anything whose session file was gone) would have dropped them both on
    // the first pass -- and the account being disabled is what should end them instead.
    $keep = $record(['kind' => 'portal', 'username' => 'live', 'cp_session' => 's1', 'expires_at' => time() + 3600]);
    $gone = $record(['kind' => 'portal', 'username' => 'revoked', 'cp_session' => 's2', 'expires_at' => time() + 3600]);
    $old = $record(['kind' => 'vpn', 'username' => 'live', 'vpn_cn' => 'alice', 'expires_at' => time() - 1]);

    eq(2, \OPNsense\SSO\SessionRegistry::sweep(), 'the expired grant and the revoked account are ended');
    truthy(is_file($keep), 'a live grant for an enabled account survives');
    falsy(is_file($gone), 'the grant of a disabled account is gone');
    falsy(is_file($old), 'so is the one past its deadline');
    unlink($keep);

    // A WebGUI session whose browser went away: core refuses it after the idle timeout,
    // but its file stays until PHP's garbage collector happens to run.
    $sessDir = sys_get_temp_dir() . '/os-sso-sweep-' . getmypid();
    @mkdir($sessDir);
    $active = $sessDir . '/sess_active';
    $idleFile = $sessDir . '/sess_idle';
    touch($active);
    touch($idleFile, time() - 7200);
    $live = $record(['kind' => 'webgui', 'username' => 'live', 'file' => $active, 'expires_at' => 0]);
    $dead = $record(['kind' => 'webgui', 'username' => 'live', 'file' => $idleFile, 'expires_at' => 0]);
    eq(1, \OPNsense\SSO\SessionRegistry::sweep(3600), 'a WebGUI session idle past the timeout is retired');
    truthy(is_file($live) && is_file($active), 'one in use is kept, with its session');
    falsy(is_file($dead), 'the idle one is no longer listed');
    falsy(is_file($idleFile), 'and its dead PHP session file goes with it');
    eq(0, \OPNsense\SSO\SessionRegistry::sweep(14400), 'within the timeout, nothing more is retired');
    unlink($live);
    array_map('unlink', glob($sessDir . '/*') ?: []);
    rmdir($sessDir);
}
