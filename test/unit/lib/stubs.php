<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Stand-ins for the OPNsense core services the SSO library calls, plus a builder for
 * the slice of config.xml it reads and writes. Only what the tested code actually
 * touches: an in-memory SimpleXML tree, a save counter, and a record of the configd
 * actions that would have run.
 */

namespace OPNsense\Core;

class Config
{
    private static ?Config $instance = null;
    private \SimpleXMLElement $root;

    /** How many times the code under test persisted config.xml. */
    public static int $saves = 0;
    /** How many times it asked for a reload. */
    public static int $reloads = 0;

    private function __construct(\SimpleXMLElement $root)
    {
        $this->root = $root;
    }

    public static function getInstance(): Config
    {
        if (self::$instance === null) {
            self::$instance = new self(new \SimpleXMLElement('<opnsense><system/></opnsense>'));
        }
        return self::$instance;
    }

    /** Test seam: install a fresh tree and reset the counters. */
    public static function useTree(\SimpleXMLElement $root): void
    {
        self::$instance = new self($root);
        self::$saves = 0;
        self::$reloads = 0;
        self::$locked = false;
        self::$lockedSaves = 0;
        Backend::$calls = [];
    }

    public function object(): \SimpleXMLElement
    {
        return $this->root;
    }

    /** Whether the code under test holds core's config lock right now. */
    public static bool $locked = false;
    /** Saves made while it did. */
    public static int $lockedSaves = 0;

    public function save()
    {
        self::$saves++;
        if (self::$locked) {
            self::$lockedSaves++;
        }
        self::$locked = false; // core's save() gives the flock up as it writes
        return true;
    }

    public function forceReload()
    {
        self::$reloads++;
        self::$locked = false; // closing the handle drops the flock
    }

    public function lock($reload = true)
    {
        self::$locked = true;
        if ($reload) {
            self::$reloads++;
        }
        return $this;
    }

    public function unlock()
    {
        self::$locked = false;
        return $this;
    }
}

class Backend
{
    /** @var array<int,array{0:string,1:array}> every configd call the code made */
    public static array $calls = [];
    /** What the next calls of an action answer, by action name (test seam). */
    public static array $answers = [];

    public function configdpRun($action, $params = [], $detach = false)
    {
        self::$calls[] = [(string)$action, (array)$params];
        if (array_key_exists((string)$action, self::$answers)) {
            return self::$answers[(string)$action];
        }
        // The two actions whose output the caller inspects.
        if (str_contains((string)$action, 'vpn_verdict')) {
            return 'ok';
        }
        if (str_contains((string)$action, 'captiveportal allow')) {
            return '{"sessionId":"cp-session-1","clientState":"AUTHORIZED"}';
        }
        return 'OK';
    }

    public function configdRun($command, $detach = false)
    {
        self::$calls[] = [(string)$command, []];
        return 'OK';
    }
}

namespace OPNsense\CaptivePortal;

/**
 * The slice of the core Captive Portal model CaptivePortalAuthorizer uses: a zone
 * lookup by id, where a zone carries the authentication servers it accepts and an
 * optional group to enforce.
 */
class CaptivePortal
{
    /** @var array<string,\SimpleXMLElement> zone id => zone node */
    public static array $zones = [];

    /** Test seam: install one zone. */
    public static function useZone(string $zoneId, string $authservers, string $enforceGid = ''): void
    {
        $zone = new \SimpleXMLElement('<zone/>');
        $zone->addChild('zoneid', $zoneId);
        $zone->addChild('authservers', htmlspecialchars($authservers, ENT_XML1));
        $zone->addChild('authEnforceGroup', $enforceGid);
        self::$zones[$zoneId] = $zone;
    }

    public function getByZoneID($zoneId)
    {
        return self::$zones[(string)$zoneId] ?? null;
    }
}

namespace OPNsense\Cron;

/**
 * The slice of core's Cron model SessionSweeperJob uses, including the one thing it
 * got wrong once: serializeToConfig() refuses an origin outside core's mask, which is
 * how the first sweeper migration silently created nothing (issue #12).
 */
class Cron
{
    /** Core's Cron.xml origin mask. */
    public const ORIGIN_MASK = '/^([a-z,A-Z,1-9]){0,30}$/';

    /** @var array<string,\stdClass> uuid => job, shared across instances like config.xml */
    public static array $store = [];
    public object $jobs;

    public function __construct()
    {
        $this->jobs = new \stdClass();
        $this->jobs->job = new class {
            public function iterateItems(): \Generator
            {
                yield from Cron::$store;
            }
        };
    }

    public function newDailyJob($origin, $command, $description, $weekdays = '*', $enabled = '0')
    {
        $uuid = 'job-' . count(self::$store);
        self::$store[$uuid] = (object)compact('origin', 'command', 'description', 'weekdays', 'enabled');
        return $uuid;
    }

    public function getNodeByReference(string $ref)
    {
        return self::$store[substr($ref, strlen('jobs.job.'))] ?? null;
    }

    public function serializeToConfig()
    {
        foreach (self::$store as $uuid => $job) {
            if (preg_match(self::ORIGIN_MASK, (string)$job->origin) !== 1) {
                unset(self::$store[$uuid]);
                throw new \RuntimeException("[OPNsense\\Cron\\Cron:jobs.job.$uuid.origin] Origin should be regular text of max 30 characters.");
            }
        }
        return true;
    }
}

namespace OPNsense\Base;

class ApiControllerBase
{
    public object $request;
}

/**
 * Core's migration base class, reduced to what os-sso's migrations call: run() is the
 * hook a migration overrides, and the parent's own run() (which applies model
 * defaults) has nothing to do here.
 */
class BaseModelMigration
{
    public function run($model)
    {
    }
}

namespace OPNsense\Auth\SSOProviders;

/** Core's SSO container contract and provider value object, as the login page reads them. */
interface ISSOContainer
{
    public function listProviders(): \Generator;
}

class Provider
{
    public string $id = '';
    public string $appcode = '';
    public string $name = '';
    public string $login_uri = '';
    public string $service = '';
    public string $html_content = '';

    public function __construct(array $props)
    {
        foreach (array_keys(get_class_vars(self::class)) as $key) {
            $this->$key = (string)($props[$key] ?? '');
        }
    }
}

namespace OPNsense\SSO\Test;

/**
 * Builds the config.xml slice the account and group code works on.
 *
 * Groups and users have to live in one document rooted at <opnsense>, because
 * GroupMapper reaches the group list from a user node with xpath('/opnsense/system').
 */
final class Tree
{
    /**
     * @param array<int,array<string,string>> $users  child name => value per user
     * @param array<int,array<string,mixed>>  $groups name, gid, priv (string), member (csv)
     */
    public static function build(array $users = [], array $groups = []): \SimpleXMLElement
    {
        $root = new \SimpleXMLElement('<opnsense><system><nextuid>2000</nextuid></system></opnsense>');
        foreach ($groups as $group) {
            $node = $root->system->addChild('group');
            $node->addChild('name', (string)($group['name'] ?? 'group'));
            $node->addChild('gid', (string)($group['gid'] ?? '2000'));
            foreach ((array)($group['priv'] ?? []) as $priv) {
                $node->addChild('priv', (string)$priv);
            }
            if (isset($group['member'])) {
                $node->addChild('member', (string)$group['member']);
            }
        }
        foreach ($users as $user) {
            $node = $root->system->addChild('user');
            foreach ($user as $key => $value) {
                // An array value becomes repeated children, the shape config.xml uses
                // for a user's own <priv> entries and for os-sso's <sso_subject>.
                foreach (is_array($value) ? $value : [$value] as $entry) {
                    $node->addChild((string)$key, htmlspecialchars((string)$entry, ENT_XML1));
                }
            }
        }
        \OPNsense\Core\Config::useTree($root);
        return $root;
    }

    /** The <user> node named $name, or null. */
    public static function user(\SimpleXMLElement $root, string $name): ?\SimpleXMLElement
    {
        foreach ($root->system->user as $user) {
            if ((string)$user->name === $name) {
                return $user;
            }
        }
        return null;
    }

    /** The <group> node named $name, or null. */
    public static function group(\SimpleXMLElement $root, string $name): ?\SimpleXMLElement
    {
        foreach ($root->system->group as $group) {
            if ((string)$group->name === $name) {
                return $group;
            }
        }
        return null;
    }

    /**
     * Members of a group as a list of uids.
     *
     * Reading the list the same careful way the code under test does: array_filter()
     * on its own would drop "0", so a test could not tell whether root survived a
     * membership rewrite -- which is exactly the bug this suite has to catch.
     */
    public static function members(\SimpleXMLElement $root, string $name): array
    {
        $group = self::group($root, $name);
        return $group === null ? [] : \OPNsense\SSO\GroupMembers::uids($group);
    }
}

namespace OPNsense\Auth;

/**
 * Core's local-database authenticator and connector contract, as far as the SSO server
 * types need them to load: their forms (getConfigurationOptions) are checked here.
 */
interface IAuthConnector
{
}

class Local
{
}
