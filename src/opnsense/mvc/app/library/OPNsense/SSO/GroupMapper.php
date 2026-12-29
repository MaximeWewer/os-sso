<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

/**
 * Resolves IdP-asserted groups/roles into OPNsense group membership and writes
 * it into config.xml. Privileges themselves are NEVER touched here -- the ACL
 * derives them from group membership at request time.
 *
 * Mapping strategy (additive, conservative):
 *   - defaultGroups are always granted.
 *   - each asserted IdP group is run through an explicit name->name map if the
 *     provider supplied one, otherwise matched 1:1 by (case-insensitive) name.
 *   - only OPNsense groups that actually exist are touched; unknown names are
 *     ignored (a typo in the IdP must never silently grant nothing-or-everything).
 *
 * Membership is additive by default: we add the user to resolved groups but do
 * not strip memberships we did not assert. Optional strict reconciliation
 * (deprovision-on-login) removes memberships the IdP no longer asserts -- but only
 * ones os-sso itself granted (tracked in a per-user provenance stamp), never a
 * hand-assigned local group, and never the last member of a privileged group.
 *
 * What os-sso grants is recorded in both modes. Only strict sync acts on the record
 * for ordinary groups, but it has to exist before strict sync is turned on, or before
 * a group is marked elevated: a grant nobody recorded reads as the operator's, and
 * then nothing ever takes it away.
 */
final class GroupMapper
{
    /** @var array<string,string> lower(idpGroup) => opnsenseGroupName */
    private array $explicitMap;

    /** when true, strip previously-granted memberships the IdP no longer asserts */
    private bool $reconcile;

    /** The stamp recording the groups os-sso last granted (kept in AccountStamps) */
    private const PROVENANCE_FIELD = 'sso_groups';

    /** @var array<string,bool> lower-cased groups only a step-up login grants (Elevation) */
    private array $elevated;

    /** when this login is a step-up: until when it elevates (unix time), 0 otherwise */
    private int $elevateUntil;

    /** the account a step-up was started by: no other is elevated ('' = whichever) */
    private string $elevateFor;

    /** @var array<string,bool> the ones among them this provider's step-up grants */
    private array $elevatable;

    /**
     * @param array<string,string> $explicitMap optional idp->opnsense name map
     * @param bool $reconcile opt-in strict group sync (deprovision on login)
     * @param array<string,bool> $elevated groups held only after a step-up (Elevation::groups)
     * @param int $elevateUntil a step-up login: when its elevation ends; 0 for an ordinary one
     * @param string $elevateFor the account the step-up was started by, '' for any
     * @param array<string,bool>|null $elevatable the elevated groups a step-up here grants,
     *        the others being another provider's; all of them when null
     */
    public function __construct(
        array $explicitMap = [],
        bool $reconcile = false,
        array $elevated = [],
        int $elevateUntil = 0,
        string $elevateFor = '',
        ?array $elevatable = null
    ) {
        $this->explicitMap = array_change_key_case($explicitMap, CASE_LOWER);
        $this->reconcile = $reconcile;
        $this->elevated = $elevated;
        $this->elevateUntil = $elevateUntil;
        $this->elevateFor = $elevateFor;
        $this->elevatable = $elevatable ?? $elevated;
    }

    /**
     * Parse an operator group-map text field into an idp => opnsense name map.
     * Accepts "idpGroup:opnsenseGroup" (or "=") pairs, comma- or newline-
     * separated; blank or malformed entries are ignored.
     *
     * @return array<string,string>
     */
    public static function parseMap(string $spec): array
    {
        $map = [];
        foreach (preg_split('/[,\r\n]+/', $spec) as $pair) {
            $parts = preg_split('/\s*[:=]\s*/', trim($pair), 2);
            if (count($parts) !== 2) {
                continue;
            }
            $idp = trim($parts[0]);
            $opn = trim($parts[1]);
            if ($idp !== '' && $opn !== '') {
                $map[$idp] = $opn;
            }
        }
        return $map;
    }

    /**
     * Ensure $userNode is a member of every resolved OPNsense group.
     *
     * @param \SimpleXMLElement $userNode config.xml system/user node (has <uid>)
     * @param NormalizedIdentity $identity asserted identity (groups[])
     * @param string[] $defaultGroups group names always granted
     * @return bool whether any membership changed (caller must persist if true)
     */
    public function sync(\SimpleXMLElement $userNode, NormalizedIdentity $identity, array $defaultGroups): bool
    {
        $uid = (string)$userNode->uid;
        if ($uid === '') {
            return false;
        }

        $changed = Elevation::expireAtLogin($userNode, time());
        $targets = $this->resolveTargetGroups($identity, $defaultGroups);
        // Additive mode with nothing to grant is a no-op; reconcile mode still has to
        // run (to strip memberships the IdP no longer asserts), and so do elevated
        // groups (to take back one granted before it was marked elevated).
        if (empty($targets) && !$this->reconcile && $this->elevated === []) {
            return $changed;
        }

        $system = $userNode->xpath('/opnsense/system')[0] ?? null;
        if ($system === null) {
            return $changed;
        }

        $granted = []; // lower-cased group names os-sso holds this user in after this login
        // What os-sso had granted before this login. A group the IdP asserts that the
        // user was ALREADY in, and not through os-sso, stays the operator's: recording
        // it as granted would let a later login, once the IdP stops asserting it, take
        // away a membership os-sso never gave.
        $previous = $this->readProvenance($userNode);
        $live = $this->elevated !== [] ? Elevation::live($userNode, time()) : [];

        foreach ($system->group as $group) {
            $groupName = strtolower((string)$group->name);
            if (isset($this->elevated[$groupName])) {
                $changed = $this->syncElevated($group, $userNode, $uid, $targets, $previous, $live) || $changed;
                continue;
            }
            if (!isset($targets[$groupName])) {
                continue;
            }
            // Refuse to auto-escalate into a privileged group via an unmapped IdP
            // group name matched 1:1 -- the IdP group name is attacker-influenced
            // (often self-service). defaultGroups and explicit operator maps are
            // trusted and may target privileged groups on purpose.
            if (
                $targets[$groupName] === 'idp'
                && !Privilege::acceptsImplicitDirectoryMembership($group)
            ) {
                \OPNsense\SSO\Syslog::write(LOG_WARNING, sprintf(
                    "os-sso: ignoring unmapped IdP group '%s' -> ACL-bearing OPNsense group '%s' " .
                    "(configure an explicit mapping or default group to allow)",
                    $groupName,
                    (string)$group->name
                ));
                continue;
            }
            if ($this->addMember($group, $uid)) {
                $changed = true;
                $granted[$groupName] = true;
            } elseif (isset($previous[$groupName])) {
                $granted[$groupName] = true;
            }
        }

        // Groups the IdP could not name are not groups it took away.
        if ($this->reconcile && !$identity->groupsUnknown) {
            $changed = $this->reconcileMemberships($system, $userNode, $uid, $granted) || $changed;
        } else {
            $changed = $this->rememberGrants($system, $userNode, $uid, $granted, $previous) || $changed;
        }

        $this->warnMissingTargets($system, $targets);

        return $changed;
    }

    /**
     * A group only a step-up login grants: granted, with its end recorded, when this
     * login is one and the IdP asserts it; otherwise left as it is while an elevation
     * holds it, and taken away when an ordinary grant from before the group was marked
     * elevated is all that holds it. Never part of the provenance stamp, so the strict
     * sync never sees it -- the sweeper ends an elevation, not a login.
     */
    private function syncElevated(
        \SimpleXMLElement $group,
        \SimpleXMLElement $userNode,
        string $uid,
        array $targets,
        array $previous,
        array $live
    ): bool {
        $groupName = strtolower((string)$group->name);
        $elevating = $this->elevateUntil > 0
            && isset($this->elevatable[$groupName])
            && ($this->elevateFor === '' || $this->elevateFor === (string)$userNode->name);
        // The 1:1 gate holds for a step-up too: past it, this is an ordinary login.
        $allowed = isset($targets[$groupName])
            && ($targets[$groupName] !== 'idp' || Privilege::acceptsImplicitDirectoryMembership($group));
        if ($allowed && $elevating) {
            $added = $this->addMember($group, $uid);
            if (!$added && !isset($live[$groupName]) && !isset($previous[$groupName])) {
                // Already a member, and not through os-sso: the operator's. Leave it as
                // it is rather than give it an end. (One os-sso granted before the group
                // was marked elevated becomes an elevation, and ends like one.)
                return false;
            }
            return Elevation::grant($userNode, $groupName, $this->elevateUntil) || $added;
        }
        if ($allowed && !isset($this->elevatable[$groupName]) && !isset($live[$groupName])) {
            \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf(
                "os-sso: not granting '%s' to %s: another provider grants it by step-up only",
                (string)$group->name,
                (string)$userNode->name
            ));
        }
        if (isset($previous[$groupName]) && !isset($live[$groupName])) {
            return $this->removeMember($group, $uid);
        }
        return false;
    }

    /**
     * Report a configured target group that does not exist on this firewall.
     *
     * The loop above walks the groups that DO exist, so a name it was asked for and did
     * not find simply never comes up: a typo in "Default groups" or on the right-hand
     * side of the group map produced a user with none of the privileges the operator
     * thought they had granted, and left no trace anywhere to explain it.
     *
     * Only names the operator typed are reported. IdP-asserted ones are skipped, because
     * the 1:1 fallback makes every group the IdP sends a target and most legitimately
     * have no counterpart here -- warning about those would bury the real mistakes.
     */
    private function warnMissingTargets(\SimpleXMLElement $system, array $targets): void
    {
        $existing = [];
        foreach ($system->group as $group) {
            $existing[strtolower((string)$group->name)] = true;
        }
        foreach ($targets as $name => $origin) {
            if ($origin === 'idp' || isset($existing[$name])) {
                continue;
            }
            \OPNsense\SSO\Syslog::write(LOG_WARNING, sprintf(
                "os-sso: %s group '%s' does not exist on this firewall, nothing was granted for it " .
                "(groups are never created automatically -- add it under System > Access > Groups)",
                $origin === 'explicit' ? 'mapped' : 'default',
                $name
            ));
        }
    }

    /**
     * Strip memberships os-sso previously granted but this login no longer asserts.
     * Only groups recorded in the per-user provenance stamp are touched -- a group
     * the operator assigned by hand is never in it, so it is never removed. The last
     * enabled member of a privileged group is kept as a lockout backstop. Rewrites
     * the provenance stamp to the currently-granted set.
     *
     * @param array<string,bool> $granted lower-cased names granted this login
     */
    private function reconcileMemberships(
        \SimpleXMLElement $system,
        \SimpleXMLElement $userNode,
        string $uid,
        array $granted
    ): bool {
        $previous = $this->readProvenance($userNode);
        $changed = false;
        foreach ($system->group as $group) {
            $groupName = strtolower((string)$group->name);
            // Only revoke what os-sso itself previously granted and no longer asserts.
            // An elevated group is the sweeper's to end, not a login's (syncElevated).
            if (!isset($previous[$groupName]) || isset($granted[$groupName]) || isset($this->elevated[$groupName])) {
                continue;
            }
            if (Privilege::isPrivilegedGroup($group) && $this->isLastEnabledMember($group, $uid)) {
                \OPNsense\SSO\Syslog::write(LOG_WARNING, sprintf(
                    "os-sso: keeping uid %s in privileged group '%s' (would remove its last member)",
                    $uid,
                    (string)$group->name
                ));
                $granted[$groupName] = true; // kept for now, and still ours to take back
                continue;
            }
            $changed = $this->removeMember($group, $uid) || $changed;
        }
        return $this->writeProvenance($userNode, array_keys($granted)) || $changed;
    }

    /**
     * Record this login's grants without taking anything away: additive mode, or groups
     * the IdP could not name. Earlier grants stay on record for as long as the user is
     * still in the group; once somebody took them out, putting them back is the
     * operator's decision and not os-sso's.
     *
     * @param array<string,bool> $granted lower-cased names granted this login
     * @param array<string,bool> $previous lower-cased names on record before it
     */
    private function rememberGrants(
        \SimpleXMLElement $system,
        \SimpleXMLElement $userNode,
        string $uid,
        array $granted,
        array $previous
    ): bool {
        foreach ($system->group as $group) {
            $groupName = strtolower((string)$group->name);
            if (
                isset($previous[$groupName])
                && !isset($this->elevated[$groupName])
                && GroupMembers::contains($group, $uid)
            ) {
                $granted[$groupName] = true;
            }
        }
        return $this->writeProvenance($userNode, array_keys($granted));
    }

    /**
     * @return array<string,string> lower-cased OPNsense group name => provenance
     *         ('default'|'explicit'|'idp'); only 'idp' (unmapped 1:1) is gated
     *         against privileged groups at grant time.
     */
    private function resolveTargetGroups(NormalizedIdentity $identity, array $defaultGroups): array
    {
        $targets = [];
        foreach ($defaultGroups as $g) {
            $g = strtolower(trim($g));
            if ($g !== '') {
                $targets[$g] = 'default';
            }
        }
        foreach ($identity->groups as $idpGroup) {
            $key = strtolower(trim((string)$idpGroup));
            if ($key === '') {
                continue;
            }
            if (isset($this->explicitMap[$key])) {
                // Operator-defined mapping is trusted, even into privileged groups.
                $targets[strtolower($this->explicitMap[$key])] = 'explicit';
                continue;
            }
            // 1:1 fallback by name -- gated against privileged groups in sync().
            // Never downgrade a trusted (default/explicit) target to 'idp'.
            if (!isset($targets[$key])) {
                $targets[$key] = 'idp';
            }
        }
        return $targets;
    }

    private function addMember(\SimpleXMLElement $group, string $uid): bool
    {
        $members = GroupMembers::uids($group);
        if (in_array($uid, $members, true)) {
            return false; // already a member
        }
        $members[] = $uid;
        GroupMembers::set($group, $members);

        \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf(
            "os-sso: linked uid %s to group %s",
            $uid,
            (string)$group->name
        ));
        return true;
    }

    /** Remove $uid from the group's member list. */
    private function removeMember(\SimpleXMLElement $group, string $uid): bool
    {
        $members = GroupMembers::uids($group);
        if (!in_array($uid, $members, true)) {
            return false; // not a member
        }
        GroupMembers::set($group, array_values(array_diff($members, [$uid])));
        \OPNsense\SSO\Syslog::write(LOG_NOTICE, sprintf(
            "os-sso: removed uid %s from group %s (reconcile)",
            $uid,
            (string)$group->name
        ));
        return true;
    }

    /**
     * True if $uid is the only ENABLED member of $group -- i.e. removing it would
     * leave the group with no enabled member. Used as a lockout backstop before
     * revoking a privileged group.
     */
    private function isLastEnabledMember(\SimpleXMLElement $group, string $uid): bool
    {
        $others = [];
        foreach (GroupMembers::uids($group) as $member) {
            if ($member !== $uid) {
                $others[$member] = true;
            }
        }
        if (empty($others)) {
            return true; // uid is the sole member
        }
        $system = $group->xpath('/opnsense/system')[0] ?? null;
        if ($system === null) {
            return false;
        }
        foreach ($system->user as $u) {
            if (isset($others[(string)$u->uid]) && empty((string)$u->disabled)) {
                return false; // another enabled member remains
            }
        }
        return true;
    }

    /**
     * Groups os-sso granted this user (lower-cased set), from the provenance stamp on
     * the user node. Empty when the stamp is absent (a first login, or grants made in
     * additive mode by a release that did not record those -- conservatively, nothing
     * pre-existing is stripped until os-sso has recorded a grant).
     *
     * @return array<string,bool>
     */
    private function readProvenance(\SimpleXMLElement $userNode): array
    {
        $raw = AccountStamps::value($userNode, self::PROVENANCE_FIELD);
        $out = [];
        foreach (array_filter(array_map('trim', explode(',', $raw))) as $name) {
            $out[strtolower($name)] = true;
        }
        return $out;
    }

    /** Persist the currently-granted set as the provenance stamp; returns whether it
     *  changed (so the caller knows to save config.xml). */
    private function writeProvenance(\SimpleXMLElement $userNode, array $grantedNames): bool
    {
        $names = array_values(array_unique(array_map('strtolower', $grantedNames)));
        sort($names);
        $new = implode(',', $names);
        return AccountStamps::set($userNode, self::PROVENANCE_FIELD, $new);
    }
}
