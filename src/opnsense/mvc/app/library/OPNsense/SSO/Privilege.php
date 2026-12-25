<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Config;

/**
 * What counts as privileged on this firewall.
 *
 * Both answers below gate several unrelated decisions -- which account an asserted
 * identity may bind to, which one deprovisioning may disable, which group a 1:1 name
 * match may grant, which group takes membership from a directory. They were duplicated
 * across four classes, which is the wrong shape for a security definition: adding a
 * privilege to one copy and not the others silently opens the paths that kept the old
 * list.
 */
final class Privilege
{
    /**
     * Privileges that amount to owning the firewall.
     *
     * Not an exhaustive list of dangerous pages -- it is the set from which everything
     * else can be granted. page-all is unrestricted access, user-shell-access is a shell,
     * and page-system-usermanager lets its holder put themselves in any group, including
     * the ones this list protects. Restoring config.xml can grant any of those privileges
     * and is therefore equivalent to already holding them.
     */
    /**
     * Privileges that hand over the firewall, whatever else a holder is limited to.
     *
     * OPNsense 26.7 marks these itself (<authority>unrestricted</authority> in the ACL
     * files, read by unrestrictedPrivs()); this list is the floor, and covers releases
     * that do not mark them: editing users or groups or their privileges (25.7/26.1
     * split them over three entries), editing authentication servers (default groups
     * for the accounts they create, os-sso's group mapping), restoring or reverting the
     * configuration, firmware and packages, XMLRPC (the HA sync writes the whole
     * configuration), the pages core 26.7 flags, and a few it does not: Monit runs the
     * programs its page names, the trust store hands out private keys, and the factory
     * defaults come with a known root password.
     */
    public const ESCALATION_PRIVS = [
        'page-all',
        'user-shell-access',
        'page-system-usermanager',
        'page-system-usermanager-addprivs',
        // os-sso's own: linking an IdP identity to an account hands the account over.
        'page-system-sso-links',
        // ... and so does writing an authentication server, whose group mapping can
        // make anyone it signs in an administrator.
        'page-system-sso-servers',
        // ... and choosing which IdP lets a VPN client in, and the host the client's
        // browser is sent to for it.
        'page-system-sso-settings',
        'page-system-groupmanager',
        'page-system-authservers',
        'page-diagnostics-backup-restore',
        'page-diagnostics-configurationhistory',
        'page-diagnostics-authentication',
        'page-system-firmware-manualupdate',
        'page-xmlrpclibrary',
        // Chooses the peer the whole configuration is sent to, secrets included.
        'page-system-hasync',
        'page-system-advanced-admin',
        'page-system-advanced-misc',
        'page-system-generalsetup',
        'page-wizard-system',
        'page-interfaces',
        'page-interfaces-ppps',
        'page-interfaces-ppps-edit',
        'page-diagnostics-wirelessstatus',
        'page-services-monit',
        'page-system-camanager',
        'page-system-certmanager',
        'page-diagnostics-factorydefaults',
    ];

    /** Where core and plugins keep their ACL files. */
    public const ACL_GLOB = '/usr/local/opnsense/mvc/app/models/*/*/ACL/ACL.xml';

    /** @var array<string,true>|null */
    private static ?array $unrestricted = null;

    /**
     * Every privilege an installed ACL file marks <authority>unrestricted</authority>.
     *
     * @return array<string,true>
     */
    public static function unrestrictedPrivs(?string $glob = null): array
    {
        if ($glob === null && self::$unrestricted !== null) {
            return self::$unrestricted;
        }
        $found = [];
        foreach (glob($glob ?? self::ACL_GLOB) ?: [] as $file) {
            $acl = @simplexml_load_file($file); // @ - an unreadable file marks nothing
            if ($acl === false) {
                continue;
            }
            foreach ($acl->children() as $priv) {
                if (strtolower(trim((string)($priv->authority ?? ''))) === 'unrestricted') {
                    $found[$priv->getName()] = true;
                }
            }
        }
        if ($glob === null) {
            self::$unrestricted = $found;
        }
        return $found;
    }

    /** Whether one privilege hands over the firewall. */
    public static function isEscalation(string $priv): bool
    {
        return in_array($priv, self::ESCALATION_PRIVS, true) || isset(self::unrestrictedPrivs()[$priv]);
    }

    /**
     * Whether directory input may manage this group's membership without an explicit
     * operator mapping.
     *
     * Every OPNsense ACL is security-relevant, even when it is not a route to full
     * administration. IdP group names are commonly self-service and SCIM is controlled
     * by the remote directory, so implicit 1:1 mapping and SCIM may only fill groups
     * that carry no firewall privileges. Default groups and explicit group mappings are
     * separate operator decisions and are allowed to target ACL-bearing groups.
     */
    public static function acceptsImplicitDirectoryMembership(\SimpleXMLElement $group): bool
    {
        return strtolower((string)$group->name) !== 'admins' && !self::hasAnyPrivilege($group);
    }

    /**
     * A group whose membership must stay an operator decision: `admins`, or one carrying
     * any escalation privilege.
     */
    public static function isPrivilegedGroup(\SimpleXMLElement $group): bool
    {
        return strtolower((string)$group->name) === 'admins' || self::hasEscalationPriv($group);
    }

    /**
     * Does this node's own <priv> list carry a privilege that amounts to owning the
     * firewall? Shared by groups and accounts: a <priv> element is the same
     * comma-separated list on both, and an escalation privilege means the same thing
     * whichever one holds it.
     */
    private static function hasEscalationPriv(\SimpleXMLElement $node): bool
    {
        foreach ($node->priv as $priv) {
            foreach (array_filter(array_map('trim', explode(',', (string)$priv))) as $p) {
                if (self::isEscalation($p)) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * A built-in/system account, root, an account carrying an escalation privilege of
     * its own, or a member of the admins group.
     *
     * The direct privileges matter as much as the group ones: OPNsense lets an operator
     * grant page-all (or a shell, or the user manager) on the account itself, and an
     * administrator configured that way is frequently also the one wearing the WebGUI's
     * "prevent local database logins" checkbox -- so without this the account reads as
     * unprivileged AND as having no usable local password, which is precisely the
     * combination IdentityMapper and the SCIM writes are allowed to take over.
     *
     * Group membership is read from config.xml rather than taken from the node, because
     * the node knows its uid and nothing else -- the group holds the list.
     */
    public static function isPrivilegedAccount(\SimpleXMLElement $node): bool
    {
        if ((string)($node->scope ?? '') === 'system' || (string)($node->uid ?? '') === '0') {
            return true;
        }
        if (self::hasEscalationPriv($node)) {
            return true;
        }
        $uid = (string)($node->uid ?? '');
        if ($uid === '') {
            return false;
        }
        foreach ((Config::getInstance()->object()->system->group ?? []) as $group) {
            if (self::isPrivilegedGroup($group) && GroupMembers::contains($group, $uid)) {
                return true;
            }
        }
        return false;
    }

    private static function hasAnyPrivilege(\SimpleXMLElement $node): bool
    {
        foreach ($node->priv as $priv) {
            if (array_filter(array_map('trim', explode(',', (string)$priv))) !== []) {
                return true;
            }
        }
        return false;
    }
}
