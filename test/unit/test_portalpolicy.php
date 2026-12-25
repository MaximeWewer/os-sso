<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * How long a portal client may stay, and when it may come in, from the IdP's groups
 * and an optional duration claim.
 */

use OPNsense\SSO\NormalizedIdentity;
use OPNsense\SSO\PortalPolicy;

function portalId(array $groups, array $raw = []): NormalizedIdentity
{
    $id = new NormalizedIdentity('kc');
    $id->groups = $groups;
    $id->raw = $raw;
    return $id;
}

$tz = new DateTimeZone('Europe/Paris');
$at = fn(string $when) => new DateTimeImmutable($when, $tz);   // 2026-12-21 is a Monday

T::group('PortalPolicy: reading the rules');

eq(
    [['group' => 'guests', 'seconds' => 7200, 'window' => null], ['group' => '*', 'seconds' => 5400, 'window' => null]],
    PortalPolicy::parse('guests:2h, *:90'),
    'durations with a unit, or minutes when bare'
);
$rules = PortalPolicy::parse('contractors:8h@08:00-19:00/mon-fri, weekend:4h@10:00-18:00/sat,sun, night:6h@22:00-06:00');
eq([1, 2, 3, 4, 5], $rules[0]['window']['days'], 'a day range');
eq([6, 7], $rules[1]['window']['days'], 'a day list, its comma not read as a new rule');
eq([1, 2, 3, 4, 5, 6, 7], $rules[2]['window']['days'], 'no days means every day');
eq([], PortalPolicy::validate(''), 'no rules at all is valid');
foreach (['guests', 'guests:0h', 'guests:2x', 'g:1h@25:00-26:00', 'g:1h@08:00-08:00', 'g:1h@08:00-10:00/funday'] as $bad) {
    truthy(PortalPolicy::validate($bad) !== [], "refused: {$bad}");
}

T::group('PortalPolicy: what a client gets');

$spec = 'contractors:8h@08:00-19:00/mon-fri, guests:2h, night:12h@22:00-06:00/fri';
eq(7200, PortalPolicy::evaluate($spec, '', portalId(['Guests']), $at('2026-12-21 12:00')), 'the first matching group, case-insensitive');
eq(null, PortalPolicy::evaluate($spec, '', portalId(['staff']), $at('2026-12-21 12:00')), 'no rule matching: no limit of ours');
eq(3 * 3600, PortalPolicy::evaluate($spec, '', portalId(['contractors']), $at('2026-12-21 16:00')), 'cut when the window closes, sooner than the duration');
eq(8 * 3600, PortalPolicy::evaluate($spec, '', portalId(['contractors']), $at('2026-12-21 08:00')), 'the duration, when the window outlasts it');
throws(fn() => PortalPolicy::evaluate($spec, '', portalId(['contractors']), $at('2026-12-21 19:00')), "outside the portal access hours of 'contractors'", 'refused after hours');
throws(fn() => PortalPolicy::evaluate($spec, '', portalId(['contractors']), $at('2026-12-26 10:00')), 'outside', 'and on a Saturday');
eq(8 * 3600, PortalPolicy::evaluate($spec, '', portalId(['night']), $at('2026-12-25 22:00')), 'a window across midnight, in the evening of its day');
eq(3600, PortalPolicy::evaluate($spec, '', portalId(['night']), $at('2026-12-26 05:00')), 'and the next morning, still its day');
throws(fn() => PortalPolicy::evaluate($spec, '', portalId(['night']), $at('2026-12-27 05:00')), 'outside', 'but not the morning after another day');

T::group('PortalPolicy: a duration claim');

eq(1800, PortalPolicy::evaluate('', 'session_timeout', portalId([], ['session_timeout' => '1800']), $at('2026-12-21 12:00')), 'the claim alone');
eq(1800, PortalPolicy::evaluate('guests:2h', 'session_timeout', portalId(['guests'], ['session_timeout' => [1800]]), $at('2026-12-21 12:00')), 'shorter than the rule, it wins (a SAML attribute list too)');
eq(7200, PortalPolicy::evaluate('guests:2h', 'session_timeout', portalId(['guests'], ['session_timeout' => 'soon']), $at('2026-12-21 12:00')), 'a value that is no number of seconds is ignored');
