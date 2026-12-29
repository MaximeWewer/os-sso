<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * Every read and write os-sso performs on a config.xml user node.
 *
 * Two very different callers need the same primitives: IdentityMapper, which acts on
 * an identity asserted during a login, and the SCIM endpoint, which acts on a
 * directory push with no login and no assertion at all. The account rules -- what a
 * username may look like, which accounts are privileged, which ones os-sso is allowed
 * to touch -- must not be duplicated between them, because a rule enforced on only
 * one of the two paths is a rule that can be walked around by using the other.
 *
 * Nothing here decides policy. It finds, creates and edits nodes; the callers decide
 * whether they are allowed to.
 */
final class LocalAccountWriter
{
    /** @return \SimpleXMLElement[] */
    public function users(): array
    {
        $cnf = Config::getInstance()->object();
        if (empty($cnf->system) || empty($cnf->system->user)) {
            return [];
        }
        $out = [];
        foreach ($cnf->system->user as $user) {
            $out[] = $user;
        }
        return $out;
    }

    public function findByName(string $username): ?\SimpleXMLElement
    {
        foreach ($this->users() as $user) {
            if ((string)$user->name === $username) {
                return $user;
            }
        }
        return null;
    }

    /**
     * The account with this uid -- or null when there is none, or when several accounts
     * share it (see sharesUid()): there is then no telling which one is meant.
     */
    public function findByUid(string $uid): ?\SimpleXMLElement
    {
        $found = null;
        foreach ($this->users() as $user) {
            if ($uid !== '' && (string)($user->uid ?? '') === $uid) {
                if ($found !== null) {
                    return null;
                }
                $found = $user;
            }
        }
        return $found;
    }

    /**
     * Does another account carry this account's uid?
     *
     * It must not happen, but did (GHSA-wvvw-f723-h7ph): os-sso once took uids from
     * system/nextuid, a counter OPNsense 26.x no longer keeps, and so could hand out the
     * uid of an existing local account. Two accounts on one uid share everything keyed
     * by it -- group membership in core, and os-sso's own records (AccountStamps): the
     * ownership marker and the IdP bindings. An IdP login could then land on the other
     * account, and SCIM manage it. Every path that resolves an account treats such a
     * pair as unusable until an operator separates them.
     */
    public function sharesUid(\SimpleXMLElement $node): bool
    {
        $uid = (string)($node->uid ?? '');
        if ($uid === '') {
            return false;
        }
        $count = 0;
        foreach ($this->users() as $user) {
            if ((string)($user->uid ?? '') === $uid) {
                $count++;
            }
        }
        return $count > 1;
    }

    /**
     * The uids carried by more than one account, each with those accounts' names.
     *
     * @return array<string,string[]> uid => account names
     */
    public function sharedUids(): array
    {
        $byUid = [];
        foreach ($this->users() as $user) {
            $uid = (string)($user->uid ?? '');
            if ($uid !== '') {
                $byUid[$uid][] = (string)$user->name;
            }
        }
        return array_filter($byUid, fn($names) => count($names) > 1);
    }

    public function findByEmail(string $email): ?\SimpleXMLElement
    {
        foreach ($this->users() as $user) {
            if (isset($user->email) && (string)$user->email === $email) {
                return $user;
            }
        }
        return null;
    }

    /**
     * Every IdP binding recorded on an account, as "provider|subject" strings.
     *
     * Repeated <sso_subject> children rather than one: a single local account is
     * routinely reachable through more than one provider -- the same directory fronted
     * by OIDC for the WebGUI and by SAML for something else is an ordinary setup, and
     * each protocol calls the same person by a different subject. One binding PER
     * PROVIDER is the invariant that matters; one binding in total is not.
     *
     * @return string[]
     */
    public function subjectBindings(\SimpleXMLElement $node): array
    {
        return AccountStamps::values($node, 'sso_subject');
    }

    /**
     * Every provider that claims this account, from either kind of binding.
     *
     * A login records an <sso_subject>, a directory push records a <scim_ref>, and both
     * are namespaced "provider|…". Asking which providers hold an account therefore has
     * to read both: an account SCIM-provisioned by one directory and never logged into
     * carries only the second, so a question answered from <sso_subject> alone reads it
     * as claimed by nobody.
     *
     * @return string[] provider names, in the order they appear
     */
    public function claimingProviders(\SimpleXMLElement $node): array
    {
        $out = [];
        foreach (['sso_subject', 'scim_ref'] as $field) {
            foreach (AccountStamps::values($node, $field) as $ref) {
                $provider = explode('|', $ref, 2)[0];
                if ($provider !== '' && !in_array($provider, $out, true)) {
                    $out[] = $provider;
                }
            }
        }
        foreach (AccountStamps::values($node, 'scim_provider') as $provider) {
            if (!in_array($provider, $out, true)) {
                $out[] = $provider;
            }
        }
        return $out;
    }

    /** Whether this account carries any durable binding for one provider. */
    public function isClaimedBy(\SimpleXMLElement $node, string $provider): bool
    {
        return $provider !== '' && in_array($provider, $this->claimingProviders($node), true);
    }

    /** The account carrying this exact binding, or null. */
    public function findBySubject(string $subjectKey): ?\SimpleXMLElement
    {
        if ($subjectKey === '') {
            return null;
        }
        foreach ($this->users() as $user) {
            foreach ($this->subjectBindings($user) as $binding) {
                // A shared uid shares the binding too (it is kept per uid): it proves
                // nothing about which of the accounts is the IdP user's.
                if (hash_equals($binding, $subjectKey) && !$this->sharesUid($user)) {
                    return $user;
                }
            }
        }
        return null;
    }

    /**
     * The binding this account carries for one provider, '' when it has none.
     *
     * Split on the FIRST separator only: the provider name is what precedes it, and a
     * subject is free to contain one.
     */
    public function bindingFor(\SimpleXMLElement $node, string $provider): string
    {
        $prefix = $provider . '|';
        foreach ($this->subjectBindings($node) as $binding) {
            if (str_starts_with($binding, $prefix)) {
                return $binding;
            }
        }
        return '';
    }

    /** Record a binding, unless one is already present for that provider. */
    public function addBinding(\SimpleXMLElement $node, string $subjectKey): bool
    {
        $provider = explode('|', $subjectKey, 2)[0];
        if ($subjectKey === '' || $provider === '' || $this->bindingFor($node, $provider) !== '') {
            return false;
        }
        AccountStamps::add($node, 'sso_subject', $subjectKey);
        return true;
    }

    /** Drop the binding this account carries for one provider, if any. */
    public function removeBinding(\SimpleXMLElement $node, string $provider): bool
    {
        $binding = $this->bindingFor($node, $provider);
        return $binding !== '' && AccountStamps::remove($node, 'sso_subject', $binding);
    }

    public function findByStamp(string $field, string $value): ?\SimpleXMLElement
    {
        if ($value === '') {
            return null;
        }
        foreach ($this->users() as $user) {
            $stamp = $this->stamp($user, $field);
            if ($stamp !== '' && hash_equals($stamp, $value) && !$this->sharesUid($user)) {
                return $user;
            }
        }
        return null;
    }

    /**
     * Enforce a strict local-username shape before the name is used to match an
     * account or written to config.xml. We bypass the core User model (to stay
     * dependency-light), so we must re-apply its constraint here: a username
     * carrying control characters or newlines would forge syslog/audit lines, and
     * leading/trailing whitespace or interior runs invite homoglyph collisions
     * with existing accounts. Allowed: letters, digits, '.', '-', '_', and single
     * interior spaces; 1-64 chars; no edge whitespace. Or an email address in the form
     * core's own user model takes (UsernameField), which is what Entra ID, Okta and
     * Google call their users.
     */
    public function assertValidUsername(string $username): void
    {
        $valid = str_contains($username, '@')
            ? strlen($username) <= 254
                && preg_match('/^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/D', $username)
            : strlen($username) <= 64
                && preg_match('/^[A-Za-z0-9._-]+( [A-Za-z0-9._-]+)*$/D', $username);
        if (!$valid) {
            throw new \RuntimeException(
                "SSO: '" . preg_replace('/[^\x20-\x7e]/', '', $username) . "' is not a valid local " .
                "account name (allowed: letters, digits, '.', '-', '_', single interior spaces, 1-64 chars; or an email address)"
            );
        }
    }

    /**
     * Refuse the name of an account the operating system has but config.xml does not
     * (www, unbound, operator...).
     *
     * Core's own forms refuse them. os-sso has to as well: an account by that name in
     * config.xml makes the next `auth sync user` rewrite the system one -- its uid, home
     * and shell -- with what os-sso wrote, and breaks whatever service runs as it.
     */
    public function assertNotSystemName(string $name, string $passwd = '/etc/passwd'): void
    {
        if ($this->findByName($name) === null && self::systemNames($passwd, $name)) {
            throw new \RuntimeException(sprintf("SSO: '%s' is a system account name", $name));
        }
    }

    /** Whether a passwd(5)/group(5)-style file has an entry called $name. */
    public static function systemNames(string $file, string $name): bool
    {
        foreach (@file($file, FILE_IGNORE_NEW_LINES) ?: [] as $line) { // @ - no file, no names
            if ($line !== '' && $line[0] !== '#' && explode(':', $line, 2)[0] === $name) {
                return true;
            }
        }
        return false;
    }

    /** Built-in/system account, or a member of the admins group. */
    public function isPrivileged(\SimpleXMLElement $node): bool
    {
        return Privilege::isPrivilegedAccount($node);
    }

    /**
     * An account os-sso itself owns: one it created or has already claimed, carrying
     * our binding stamp.
     *
     * Deliberately NOT "has no local password". A scrambled password is the WebGUI's
     * own "prevent local database logins" checkbox, which is exactly how an operator
     * configures an LDAP- or RADIUS-backed account -- including an administrator's.
     * Reading that as "os-sso manages this" handed every such account, `admins`
     * members included, straight past guardBinding(): only accounts we own may be
     * (re)bound to an asserted identity without further proof.
     *
     * Whether an account can be bound at all is a separate question, answered by
     * hasUsableLocalPassword() below.
     */
    public function isSsoManaged(\SimpleXMLElement $node): bool
    {
        // Records are kept per uid: on a shared one they describe both accounts, so
        // they cannot say this one is ours.
        if ($this->sharesUid($node)) {
            return false;
        }
        return AccountStamps::value($node, self::OWNED_FIELD) === '1'
            || AccountStamps::value($node, 'sso_subject') !== ''
            || AccountStamps::value($node, 'scim_ref') !== ''
            || AccountStamps::value($node, 'scim_provider') !== '';
    }

    /** Set on every account create(): "os-sso made this one". */
    private const OWNED_FIELD = 'sso_owned';

    /**
     * True if the account logs in with a real local password -- i.e. a human-owned
     * account. A scrambled password (IdP-only), an empty one, or the classic unix
     * lock ("*" / "!...") is NOT usable, so such accounts are safe for SSO to bind.
     */
    public function hasUsableLocalPassword(\SimpleXMLElement $node): bool
    {
        if ((string)($node->scrambled_password ?? '') === '1') {
            return false;
        }
        $pw = (string)($node->password ?? '');
        return $pw !== '' && $pw !== '*' && ($pw[0] ?? '') !== '!';
    }

    /**
     * Create a local user node. No usable local password: the only way in is the IdP.
     *
     * @param array $attrs name (required), descr, email, comment, and any extra
     *                     scalar children to stamp (sso_subject, scim_ref,
     *                     scim_provider, ...)
     */
    public function create(array $attrs): \SimpleXMLElement
    {
        $username = (string)($attrs['name'] ?? '');
        $this->assertValidUsername($username);
        $this->assertNotSystemName($username);

        $cnf = Config::getInstance()->object();
        $node = $cnf->system->addChild('user');
        self::ensureUuid($node);
        $node->addChild('name', $this->xml($username));
        $node->addChild('descr', $this->xml((string)($attrs['descr'] ?? '') ?: $username));
        if (!empty($attrs['email'])) {
            $node->addChild('email', $this->xml((string)$attrs['email']));
        }
        $node->addChild('comment', $this->xml((string)($attrs['comment'] ?? 'Created by os-sso')));
        $node->addChild('scope', 'user');
        $node->addChild('disabled', empty($attrs['disabled']) ? '0' : '1');
        $node->addChild('password', '*');
        $node->addChild('scrambled_password', '1');
        $node->addChild('uid', (string)$this->nextUid($cnf));
        // Stamps after the uid: they are kept against it, not on the node (see
        // AccountStamps for why core would erase them there). The ownership marker
        // first, independent of the optional binding stamps below: an account
        // provisioned over SCIM without an externalId, or from an identity carrying no
        // `sub`, has no stamp to speak of but is still ours.
        AccountStamps::set($node, self::OWNED_FIELD, '1');
        foreach (['sso_subject', 'scim_ref', 'scim_provider'] as $stamp) {
            if (!empty($attrs[$stamp])) {
                AccountStamps::set($node, $stamp, (string)$attrs[$stamp]);
            }
        }
        return $node;
    }

    /**
     * Give a <user> node the persistent uuid attribute core's user model keys on.
     *
     * Users live in an MVC model since OPNsense 25.x, and an entry without a uuid gets
     * a fresh one invented on every load: the user list shows the account, but the
     * edit form asks for an id that no longer exists and comes back empty, and delete
     * cannot find it either -- until something saves the whole model and the invented
     * id finally sticks (issue #8). Same format as core's BaseField::generateUUID().
     *
     * @return bool whether a uuid was added (an existing one is never replaced)
     */
    public static function ensureUuid(\SimpleXMLElement $node): bool
    {
        if ((string)($node->attributes()['uuid'] ?? '') !== '') {
            return false;
        }
        $node->addAttribute('uuid', sprintf(
            '%04x%04x-%04x-%04x-%04x-%04x%04x%04x',
            random_int(0, 0xffff),
            random_int(0, 0xffff),
            random_int(0, 0xffff),
            random_int(0, 0x0fff) | 0x4000,
            random_int(0, 0x3fff) | 0x8000,
            random_int(0, 0xffff),
            random_int(0, 0xffff),
            random_int(0, 0xffff)
        ));
        return true;
    }

    /** One os-sso stamp of an account ('' when absent); see AccountStamps. */
    public function stamp(\SimpleXMLElement $node, string $field): string
    {
        return AccountStamps::value($node, $field);
    }

    /** Set a scalar child, adding it when absent. Returns whether anything changed. */
    public function setField(\SimpleXMLElement $node, string $field, string $value): bool
    {
        if (AccountStamps::isStamp($field)) {
            return AccountStamps::set($node, $field, $value);
        }
        if ((string)($node->{$field} ?? '') === $value) {
            return false;
        }
        unset($node->{$field});
        if ($value !== '') {
            $node->addChild($field, $this->xml($value));
        }
        return true;
    }

    /** Stamp an external identifier once; never overwrite an existing one. */
    public function stampOnce(\SimpleXMLElement $node, string $field, string $value): bool
    {
        if (AccountStamps::isStamp($field)) {
            return $value !== '' && AccountStamps::value($node, $field) === ''
                && AccountStamps::set($node, $field, $value);
        }
        if ($value === '' || (string)($node->{$field} ?? '') !== '') {
            return false;
        }
        $node->addChild($field, $this->xml($value));
        return true;
    }

    /** @return bool whether the flag changed */
    public function setDisabled(\SimpleXMLElement $node, bool $disabled): bool
    {
        $current = !empty((string)($node->disabled ?? ''));
        if ($current === $disabled) {
            return false;
        }
        return $this->setField($node, 'disabled', $disabled ? '1' : '0');
    }

    /**
     * Persist config.xml and tell the rest of the system about it.
     *
     * @param bool $syncAccount the account appeared or changed name, so the unix side
     *                          has to be reconciled ("auth sync user", which also drops
     *                          a local entry left behind under the old name); an
     *                          ordinary edit only needs "auth user changed"
     */
    public function persist(string $username, bool $syncAccount = false): void
    {
        Config::getInstance()->save();
        (new Backend())->configdpRun($syncAccount ? 'auth sync user' : 'auth user changed', [$username]);
        if ($syncAccount) {
            Config::getInstance()->forceReload();
        }
    }

    /**
     * A uid nothing has ever pointed at: above every account, every group member and
     * every os-sso record, and above system/nextuid where an older OPNsense keeps it.
     *
     * Never the lowest free one, as core's UidField picks: a uid that no account carries
     * may still be listed in a group's <member> or own an os-sso record, left behind by
     * a deleted account, and the new account would inherit both (GHSA-wvvw-f723-h7ph).
     * Counting from system/nextuid alone handed out uids already in use wherever that
     * counter is missing, which is everywhere on OPNsense 26.x.
     */
    private function nextUid(\SimpleXMLElement $cnf): int
    {
        $next = max(2000, (int)($cnf->system->nextuid ?? 0));
        foreach ($cnf->system->user ?? [] as $user) {
            $next = max($next, (int)$user->uid + 1);
        }
        foreach ($cnf->system->group ?? [] as $group) {
            foreach (GroupMembers::uids($group) as $uid) {
                $next = max($next, (int)$uid + 1);
            }
        }
        foreach ($cnf->OPNsense->SSO->accounts->account ?? [] as $record) {
            $next = max($next, (int)$record['uid'] + 1);
        }
        if ($next > 65533) {
            // FreeBSD reserves 65534 (nobody) and 65535; core's own range ends there.
            throw new \RuntimeException('SSO: no unused uid left below 65534 for a new account');
        }
        // Kept for an OPNsense that still reads it, so it never hands this uid out.
        $cnf->system->nextuid = (string)($next + 1);
        return $next;
    }

    /**
     * A value safe to hand to SimpleXML::addChild().
     *
     * Escaping the markup characters is only half of it. SimpleXML writes what it is
     * given byte for byte, and config.xml is re-parsed on every load -- so a value
     * carrying a control character or a broken UTF-8 sequence produces a document
     * nothing can read afterwards, and OPNsense falls back to a backup config. Every
     * string that lands here comes from outside: a display name or an email out of an
     * ID token, a SCIM payload, an IdP subject. Display names in particular are
     * self-service at most directories, so this is reachable by any account the IdP
     * will authenticate.
     *
     * So: drop invalid UTF-8 first (a lone continuation byte is not "a character" the
     * regex below can even see), then everything XML 1.0 does not admit as a character
     * -- the C0 controls other than tab/LF/CR, the surrogate range, and the two
     * non-characters -- and only then escape.
     */
    private function xml(string $value): string
    {
        return htmlspecialchars(self::xmlText($value), ENT_XML1);
    }

    /** The XML-safe text of a value, before escaping (see xml() for what goes). */
    public static function xmlText(string $value): string
    {
        if (!mb_check_encoding($value, 'UTF-8')) {
            // Drop the offending bytes rather than let mbstring substitute its "?" --
            // a stamp we match on later must not gain characters it never had.
            $substitute = mb_substitute_character();
            mb_substitute_character('none');
            $value = (string)mb_convert_encoding($value, 'UTF-8', 'UTF-8');
            mb_substitute_character($substitute);
        }
        $clean = preg_replace(
            '/[^\x{9}\x{A}\x{D}\x{20}-\x{D7FF}\x{E000}-\x{FFFD}\x{10000}-\x{10FFFF}]/u',
            '',
            $value
        );
        return $clean ?? '';
    }
}
