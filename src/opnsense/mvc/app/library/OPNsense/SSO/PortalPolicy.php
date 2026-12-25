<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/**
 * How long a captive-portal client may stay, and when it may come in at all, decided by
 * the IdP: by the groups it asserts, and optionally by a claim carrying a duration (what
 * RADIUS calls Session-Timeout).
 *
 * The rules, comma separated, first match wins:
 *
 *   guests:2h, contractors:8h@08:00-19:00/mon-fri, *:1d
 *
 * A rule is "<group or *>:<duration>[@HH:MM-HH:MM[/days]]". The duration takes s, m, h or
 * d (a bare number is minutes, as the zone's own timeouts are). The window is in the
 * firewall's time zone, may cross midnight (22:00-06:00, whose day is the one it starts
 * on), and days are mon..sun, as a range or a list ("mon-fri", "sat,sun").
 *
 * Outside its window a login is refused; inside, the session is cut when the window
 * closes. The time granted is the shortest of the rule's duration, the claim and what is
 * left of the window; with no rule matching and no claim, there is no limit of ours (the
 * zone's hard and idle timeouts still apply).
 */
final class PortalPolicy
{
    private const DAYS = ['mon' => 1, 'tue' => 2, 'wed' => 3, 'thu' => 4, 'fri' => 5, 'sat' => 6, 'sun' => 7];

    /** group : duration [@ HH:MM-HH:MM [/ days]] */
    private const RULE = '#^([^:]+):\s*(\d+)\s*([smhd]?)\s*'
        . '(?:@\s*(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})\s*(?:/\s*([a-z;\-]+))?)?$#i';

    /**
     * @return array<int,array{group:string,seconds:int,window:?array{from:int,to:int,days:int[],text:string}}>
     * @throws \InvalidArgumentException naming the rule that does not read
     */
    public static function parse(string $spec): array
    {
        $rules = [];
        foreach (array_filter(array_map('trim', explode(',', self::joinDayLists($spec)))) as $rule) {
            if (!preg_match(self::RULE, $rule, $m)) {
                throw new \InvalidArgumentException(sprintf('cannot read the portal rule "%s"', $rule));
            }
            $seconds = (int)$m[2] * ['s' => 1, 'm' => 60, '' => 60, 'h' => 3600, 'd' => 86400][strtolower($m[3])];
            if ($seconds <= 0) {
                throw new \InvalidArgumentException(sprintf('the portal rule "%s" grants no time', $rule));
            }
            $window = null;
            if (($m[4] ?? '') !== '') {
                $from = (int)$m[4] * 60 + (int)$m[5];
                $to = (int)$m[6] * 60 + (int)$m[7];
                $impossible = (int)$m[4] > 23 || (int)$m[6] > 24 || (int)$m[5] > 59 || (int)$m[7] > 59
                    || $to > 1440 || $from === $to;
                if ($impossible) {
                    throw new \InvalidArgumentException(
                        sprintf('the portal rule "%s" has an impossible time window', $rule)
                    );
                }
                $window = [
                    'from' => $from,
                    'to' => $to,
                    'days' => self::days((string)($m[8] ?? ''), $rule),
                    'text' => trim(substr($rule, strpos($rule, '@') + 1)),
                ];
            }
            $rules[] = ['group' => trim($m[1]), 'seconds' => $seconds, 'window' => $window];
        }
        return $rules;
    }

    /** @return string[] validation messages for the auth-server form */
    public static function validate(string $spec): array
    {
        try {
            self::parse($spec);
            return [];
        } catch (\InvalidArgumentException $e) {
            return [$e->getMessage()];
        }
    }

    /**
     * Seconds this client may stay, or null for no limit of ours.
     *
     * @throws \RuntimeException when the matching rule's window is closed right now
     */
    public static function evaluate(
        string $spec,
        string $timeoutClaim,
        NormalizedIdentity $identity,
        \DateTimeImmutable $now
    ): ?int {
        $limits = [];
        $claimed = $timeoutClaim !== '' ? ClaimPath::get($identity->raw, $timeoutClaim) : null;
        if (is_array($claimed)) {
            $claimed = reset($claimed);
        }
        if (is_scalar($claimed) && ctype_digit(trim((string)$claimed)) && (int)$claimed > 0) {
            $limits[] = (int)$claimed;
        }

        $groups = array_map(fn($g) => strtolower((string)$g), $identity->groups);
        foreach (self::parse($spec) as $rule) {
            if ($rule['group'] !== '*' && !in_array(strtolower($rule['group']), $groups, true)) {
                continue;
            }
            $limits[] = $rule['seconds'];
            if ($rule['window'] !== null) {
                $left = self::secondsLeft($rule['window'], $now);
                if ($left <= 0) {
                    throw new \RuntimeException(sprintf(
                        "outside the portal access hours of '%s' (%s)",
                        $rule['group'],
                        $rule['window']['text']
                    ));
                }
                $limits[] = $left;
            }
            break;
        }
        return $limits === [] ? null : min($limits);
    }

    /** Now, in the firewall's configured time zone (System > Settings > General). */
    public static function now(): \DateTimeImmutable
    {
        $zone = trim((string)(\OPNsense\Core\Config::getInstance()->object()->system->timezone ?? ''));
        try {
            return new \DateTimeImmutable('now', new \DateTimeZone($zone !== '' ? $zone : 'UTC'));
        } catch (\Exception $e) {
            return new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        }
    }

    /** Seconds until the window closes, 0 when it is closed now. */
    private static function secondsLeft(array $window, \DateTimeImmutable $now): int
    {
        $minute = (int)$now->format('G') * 60 + (int)$now->format('i');
        $second = (int)$now->format('s');
        $today = (int)$now->format('N');
        $yesterday = $today === 1 ? 7 : $today - 1;
        $from = $window['from'];
        $to = $window['to'];
        $days = $window['days'];

        if ($from < $to) {
            if (in_array($today, $days, true) && $minute >= $from && $minute < $to) {
                return ($to - $minute) * 60 - $second;
            }
            return 0;
        }
        // Across midnight: the evening part belongs to today, the morning to yesterday.
        if ($minute >= $from && in_array($today, $days, true)) {
            return (1440 - $minute + $to) * 60 - $second;
        }
        if ($minute < $to && in_array($yesterday, $days, true)) {
            return ($to - $minute) * 60 - $second;
        }
        return 0;
    }

    /** @return int[] ISO days (1 = Monday) */
    private static function days(string $spec, string $rule): array
    {
        if ($spec === '') {
            return range(1, 7);
        }
        $out = [];
        foreach (explode(';', strtolower($spec)) as $part) {
            $ends = explode('-', $part);
            if (count($ends) > 2 || !isset(self::DAYS[$ends[0]]) || !isset(self::DAYS[end($ends)])) {
                throw new \InvalidArgumentException(sprintf('the portal rule "%s" names an unknown day', $rule));
            }
            $a = self::DAYS[$ends[0]];
            $b = self::DAYS[end($ends)];
            for ($d = $a;; $d = $d % 7 + 1) {
                $out[$d] = $d;
                if ($d === $b) {
                    break;
                }
            }
        }
        return array_values($out);
    }

    /**
     * Day lists are written with commas ("sat,sun") but commas also separate rules:
     * turn the ones inside a day list into ';' before splitting.
     */
    private static function joinDayLists(string $spec): string
    {
        return (string)preg_replace_callback(
            '#/\s*([a-z]{3}(?:\s*[,\-]\s*[a-z]{3})*)(?=\s*(?:,|$))#i',
            fn($m) => '/' . preg_replace('/\s*,\s*/', ';', preg_replace('/\s+/', '', $m[1])),
            $spec
        );
    }
}
