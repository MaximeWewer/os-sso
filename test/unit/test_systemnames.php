<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

use OPNsense\SSO\LocalAccountWriter;
use OPNsense\SSO\Test\Tree;

T::group('LocalAccountWriter: the operating system\'s own account names are not handed out');

$passwd = sys_get_temp_dir() . '/os-sso-passwd-' . getmypid();
file_put_contents($passwd, "# comment\nroot:*:0:0::0:0:Charlie &:/root:/bin/csh\nwww:*:80:80::0:0:World Wide Web Owner:/nonexistent:/usr/sbin/nologin\nalice:*:2000:65534::0:0:alice:/home/alice:/bin/sh\n");
truthy(LocalAccountWriter::systemNames($passwd, 'www'), 'www is in the file');
falsy(LocalAccountWriter::systemNames($passwd, 'ww'), 'a prefix is not');
falsy(LocalAccountWriter::systemNames($passwd, 'comment'), 'nor a comment');

Tree::build([['name' => 'alice', 'uid' => '2000']]);
$writer = new LocalAccountWriter();
throws(fn() => $writer->assertNotSystemName('www', $passwd), 'system account name', 'a system account\'s name is refused');
$writer->assertNotSystemName('alice', $passwd);
T::ok('the name of an account config.xml has (shell users are in /etc/passwd too) is not');
$writer->assertNotSystemName('bob', $passwd);
T::ok('nor a name nobody has');
@unlink($passwd);
