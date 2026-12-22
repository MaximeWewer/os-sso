<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * A subject is stored trimmed and XML-clean and looked up as asserted: one that would
 * change on the way into config.xml is refused, so it can neither miss its own binding
 * nor collide with somebody else's.
 */

use OPNsense\SSO\NormalizedIdentity;

T::group('NormalizedIdentity: a subject is looked up as it is stored');

eq('248289761001', NormalizedIdentity::subject('248289761001'), 'an ordinary subject passes as is');
eq('', NormalizedIdentity::subject(''), 'an empty one too (the mappers refuse it on their own terms)');
eq('CN=Jane Doe,OU=Staff', NormalizedIdentity::subject('CN=Jane Doe,OU=Staff'), 'inner spaces are part of it');
throws(fn() => NormalizedIdentity::subject('alice '), 'edge whitespace', 'trailing whitespace is refused');
throws(fn() => NormalizedIdentity::subject("\talice"), 'edge whitespace', 'and leading');
throws(fn() => NormalizedIdentity::subject("ali\x01ce"), 'control characters', 'a control character is refused');
throws(fn() => NormalizedIdentity::subject("alice\xff"), 'invalid UTF-8', 'and so is invalid UTF-8');
