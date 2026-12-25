<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * Carry os-sso's account changes to the HA backup when they happen, not at the next sync.
 *
 * A SCIM deactivation, a deprovisioned or inactive account, an elevation or an exchanged
 * API key taken back: each is a write to config.xml on the node that made it, and
 * XMLRPC used to copy it to the backup only when somebody next synchronised. Until
 * then a failover brought back what the directory had revoked. When the operator
 * already synchronises **Users and Groups** to a peer, every os-sso change to
 * config.xml now pushes those two sections, and os-sso's own records about them, to
 * that peer:
 *
 *  - ConfigLock calls changed() after a callback that changed config.xml: it marks a
 *    change pending and starts the "sso ha_sync" configd action in the background, so
 *    neither a login nor a SCIM request waits on the peer;
 *  - run() waits until no change has come for QUIET seconds (a directory pushing a
 *    thousand users is one push, not a thousand), at most MAX_WAIT, then sends what
 *    config.xml holds at that moment the way core's own sync does
 *    (opnsense.restore_config_section). A change marked while it pushes is pushed
 *    next, by the same run;
 *  - the sweeper retries a change still pending after STALE seconds, so a peer that
 *    was down or a run that died is caught up within ten minutes.
 *
 * The records go with the accounts because the accounts are not safe without them: an
 * elevated account arriving without its end would stay an administrator on the backup for
 * good, an exchanged API key would never expire there, and an account without its binding
 * could be claimed by whoever presents its username first.
 *
 * Nothing else is sent, and no service is reloaded on the peer: unlike a full sync,
 * nothing an operator saved but has not applied yet (a firewall rule, say) leaves the
 * master. Nothing is sent from a CARP backup, nor when the operator does not synchronise
 * users and groups: that choice stays theirs.
 */
final class HaSync
{
    /** What os-sso changes in config.xml that a revocation depends on. */
    public const SECTIONS = ['system.user', 'system.group', 'OPNsense.SSO.accounts', 'OPNsense.SSO.scimgroups'];
    /** The core HA sync item that covers them (plugins.inc.d/core.inc). */
    public const SYNC_ITEM = 'users';

    /** Seconds without a new change before pushing. */
    public const QUIET = 10;
    /** Longest a change waits for the burst it belongs to end. */
    public const MAX_WAIT = 60;
    /** Age after which the sweeper pushes a change nothing pushed. */
    public const STALE = 120;

    /** @var string|null test seam: the state directory */
    public static ?string $dir = null;
    /** @var callable|null test seam: fn(): void, what starts a background run */
    public static $spawn = null;
    /** @var callable|null test seam: fn(array $target, array $sections): void, throws on failure */
    public static $push = null;
    /** @var callable|null test seam: fn(): bool */
    public static $isBackup = null;
    /** @var callable|null test seam: fn(int $seconds): void */
    public static $sleep = null;
    /** @var callable|null test seam: fn(): int */
    public static $clock = null;

    /**
     * Where to push, from core's HA settings, or null when users and groups are not
     * synchronised to a peer.
     *
     * @return array{url:string,username:string,password:string}|null
     */
    public static function target(): ?array
    {
        $cnf = Config::getInstance()->object();
        $ha = $cnf->hasync ?? null;
        if ($ha === null) {
            return null;
        }
        $peer = trim((string)($ha->synchronizetoip ?? ''));
        $items = array_map('trim', explode(',', (string)($ha->syncitems ?? '')));
        if ($peer === '' || !in_array(self::SYNC_ITEM, $items, true)) {
            return null;
        }
        // The same URL core's rc.filter_synchronize builds.
        if (stripos($peer, 'http') === 0) {
            $url = rtrim($peer, '/') . '/xmlrpc.php';
        } else {
            if (filter_var($peer, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
                $peer = '[' . $peer . ']';
            }
            $protocol = trim((string)($cnf->system->webgui->protocol ?? '')) ?: 'https';
            $port = trim((string)($cnf->system->webgui->port ?? ''));
            $url = $protocol . '://' . $peer . ($port !== '' ? ':' . $port : '') . '/xmlrpc.php';
        }
        return [
            'url' => $url,
            'username' => trim((string)($ha->username ?? '')) ?: 'root',
            'password' => (string)($ha->password ?? ''),
        ];
    }

    /**
     * config.xml was just changed by os-sso: have the change reach the peer. Never
     * throws -- the change itself is made, and the sweeper retries what is pending.
     */
    public static function changed(): void
    {
        try {
            if (self::target() === null) {
                return;
            }
            self::mark();
            if (self::$spawn !== null) {
                (self::$spawn)();
            } else {
                (new Backend())->configdRun('sso ha_sync', true);
            }
        } catch (\Throwable $e) {
            Syslog::write(LOG_WARNING, 'os-sso: could not start the HA sync: ' . $e->getMessage());
        }
    }

    /** Whether a change is pending for longer than STALE: the sweeper's cue. */
    public static function stale(): bool
    {
        $mark = self::readMark();
        return $mark !== null && self::now() - (int)$mark >= self::STALE;
    }

    /**
     * Push what is pending, once the burst it belongs to has ended.
     *
     * @return string pushed, none (nothing pending), busy (another run has it),
     *     backup, off (users and groups no longer synchronised) or failed
     */
    public static function run(): string
    {
        $fp = @fopen(self::path('ha-sync.lock'), 'c');
        if ($fp === false) {
            return 'failed';
        }
        if (!flock($fp, LOCK_EX | LOCK_NB)) {
            fclose($fp);
            return 'busy';
        }
        $result = 'none';
        try {
            $start = self::now();
            while (($mark = self::readMark()) !== null) {
                // Until the changes stop coming, within MAX_WAIT.
                while (self::now() - (float)$mark < self::QUIET && self::now() - $start < self::MAX_WAIT) {
                    self::sleep(1);
                    $mark = self::readMark() ?? $mark;
                }
                if (self::isBackup()) {
                    self::clear($mark);
                    return 'backup';
                }
                Config::getInstance()->forceReload();
                $target = self::target();
                if ($target === null) {
                    self::clear($mark);
                    return 'off';
                }
                try {
                    self::push($target);
                } catch (\Throwable $e) {
                    AuditLog::event('ha_sync_failed', [
                        'peer' => $target['url'],
                        'error' => trim((string)preg_replace('/\s+/', ' ', $e->getMessage())),
                    ], LOG_ERR);
                    return 'failed';
                }
                Syslog::write(LOG_NOTICE, 'os-sso: pushed users and groups to the HA peer ' . $target['url']);
                $result = 'pushed';
                // Only the change this push carried: one marked during it goes next.
                self::clear($mark);
            }
        } finally {
            flock($fp, LOCK_UN);
            fclose($fp);
        }
        // A change marked after the last check but before the lock was let go: the run
        // its change started found this one busy and left it.
        if (self::readMark() !== null) {
            $again = self::run();
            return $again === 'none' || $again === 'busy' ? $result : $again;
        }
        return $result;
    }

    private static function push(array $target): void
    {
        if (self::$push !== null) {
            (self::$push)($target, self::SECTIONS);
            return;
        }
        require_once 'config.inc';
        require_once 'XMLRPC_Client.inc';
        // The XMLRPC client reads hasync.verifypeer from the legacy global.
        global $config;
        $config = Config::getInstance()->toArray(listtags());
        $data = [];
        foreach (['user', 'group'] as $sub) {
            $data['system'][$sub] = $config['system'][$sub] ?? [];
        }
        self::removeNosync($data);
        $data['OPNsense']['SSO'] = self::records();
        $client = new \SimpleXMLRPC_Client($target['url'], 240);
        $client->setCredentials($target['username'], $target['password']);
        if (!$client->query('opnsense.restore_config_section', $data)) {
            throw new \RuntimeException((string)$client->error);
        }
        $response = $client->getResponse();
        if (!is_array($response) && trim((string)$response) === 'Authentication failed') {
            throw new \RuntimeException('the peer refused the HA sync credentials');
        }
    }

    /**
     * os-sso's records about accounts and SCIM groups, as the array core's handler merges.
     *
     * Built here rather than taken from Config::toArray(): always a list, so the peer
     * replaces its own instead of merging one record into another, and '' when there is
     * none, which empties the peer's -- an empty list would leave it as it is.
     *
     * @return array{accounts:array|string,scimgroups:array|string}
     */
    public static function records(): array
    {
        $sso = Config::getInstance()->object()->OPNsense->SSO ?? null;
        $out = [];
        foreach (['accounts' => 'account', 'scimgroups' => 'group'] as $section => $tag) {
            $items = [];
            foreach ($sso->{$section}->{$tag} ?? [] as $record) {
                $item = [];
                foreach ($record->attributes() as $name => $value) {
                    $item['@attributes'][$name] = (string)$value;
                }
                foreach ($record->children() as $name => $value) {
                    $item[$name][] = (string)$value;
                }
                $items[] = $item;
            }
            $out[$section] = $items === [] ? '' : [$tag => $items];
        }
        return $out;
    }

    /** What core's sync leaves out: every record flagged nosync, at any depth. */
    public static function removeNosync(array &$tree): void
    {
        foreach ($tree as $key => &$value) {
            if (is_array($value)) {
                if (!empty($value['nosync'])) {
                    unset($tree[$key]);
                } else {
                    self::removeNosync($value);
                }
            }
        }
    }

    /** Mark a change pending; the mark is its time, which run() compares, not the file's. */
    private static function mark(): void
    {
        self::withMark(function ($fp) {
            ftruncate($fp, 0);
            rewind($fp);
            fwrite($fp, sprintf('%.6f', self::now()));
        });
    }

    private static function readMark(): ?string
    {
        $mark = self::withMark(function ($fp) {
            rewind($fp);
            return trim((string)stream_get_contents($fp));
        });
        return is_string($mark) && $mark !== '' ? $mark : null;
    }

    /** Drop the mark, unless a newer change replaced it meanwhile. */
    private static function clear(string $mark): void
    {
        self::withMark(function ($fp) use ($mark) {
            rewind($fp);
            if (trim((string)stream_get_contents($fp)) === $mark) {
                ftruncate($fp, 0);
            }
        });
    }

    /**
     * The pending mark, under its own lock: a change marked between run() reading the
     * mark and dropping it would otherwise be dropped with it.
     */
    private static function withMark(callable $fn)
    {
        $file = self::path('ha-sync.pending');
        $fp = @fopen($file, 'c+');
        if ($fp === false) {
            return null;
        }
        @chmod($file, 0600);
        try {
            if (!flock($fp, LOCK_EX)) {
                return null;
            }
            return $fn($fp);
        } finally {
            flock($fp, LOCK_UN);
            fclose($fp);
        }
    }

    private static function isBackup(): bool
    {
        return self::$isBackup !== null ? (bool)(self::$isBackup)() : Carp::isBackup();
    }

    private static function sleep(int $seconds): void
    {
        self::$sleep !== null ? (self::$sleep)($seconds) : sleep($seconds);
    }

    private static function now(): float
    {
        return self::$clock !== null ? (float)(self::$clock)() : microtime(true);
    }

    private static function path(string $name): string
    {
        return (self::$dir ?? StateDir::path('run')) . '/' . $name;
    }
}
