<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Config;

/**
 * An administrator's own word on which IdP identity owns which local account.
 *
 * A login binds an account by itself only on a match it can trust: the account the
 * subject is already bound to, or a first-time match on the username claim or a
 * verified email -- and that first-time match is refused whenever it could be a
 * takeover (an account with its own password, a privileged account another provider
 * holds, strict binding). Those refusals have no way past them from the login side,
 * by design: the asserting IdP is the party they distrust. This is the way past them
 * from the other side. The operator names the account, the provider and the subject,
 * and the next login of that subject finds the account by its binding, the one match
 * none of the refusals apply to.
 *
 * Writing a binding is account management: it decides who gets into an account and
 * therefore into whatever it can reach. The API that calls this sits behind its own
 * privilege, which Privilege counts as an escalation.
 */
final class AccountLinks
{
    private LocalAccountWriter $accounts;

    public function __construct(?LocalAccountWriter $accounts = null)
    {
        $this->accounts = $accounts ?? new LocalAccountWriter();
    }

    /**
     * Bind $username to $provider's $subject, replacing whatever that provider was
     * bound to on this account.
     *
     * @param string $by the administrator doing it, for the audit log
     * @return bool false when the binding was already exactly that
     * @throws \RuntimeException when it would be ambiguous or unsafe
     */
    public function link(string $username, string $provider, string $subject, string $by): bool
    {
        $subject = NormalizedIdentity::subject(trim($subject));
        if ($subject === '') {
            throw new \RuntimeException('a subject identifier is required');
        }
        self::assertProvider($provider);
        $key = $provider . '|' . $subject;

        return (bool)ConfigLock::with(function () use ($username, $provider, $key, $subject, $by) {
            $node = $this->account($username);
            $holder = $this->accounts->findBySubject($key);
            if ($holder !== null && (string)$holder->name !== (string)$node->name) {
                throw new \RuntimeException(sprintf(
                    "that identity of '%s' is already linked to '%s'; unlink it there first",
                    $provider,
                    (string)$holder->name
                ));
            }
            $previous = $this->accounts->bindingFor($node, $provider);
            if ($previous === $key) {
                return false;
            }
            $this->accounts->removeBinding($node, $provider);
            $this->accounts->addBinding($node, $key);
            $this->accounts->persist((string)$node->name);
            AuditLog::event('account_linked', [
                'user' => (string)$node->name,
                'provider' => $provider,
                'subject' => $subject,
                'replaced' => $previous !== '' ? explode('|', $previous, 2)[1] : '',
                'by' => $by,
            ], LOG_WARNING);
            return true;
        });
    }

    /**
     * Remove $provider's binding from $username, and end what that provider's logins
     * opened on it: the link is what let them in.
     *
     * @return bool whether there was one
     */
    public function unlink(string $username, string $provider, string $by): bool
    {
        $removed = (bool)ConfigLock::with(function () use ($username, $provider, $by) {
            $node = $this->account($username);
            $previous = $this->accounts->bindingFor($node, $provider);
            if (!$this->accounts->removeBinding($node, $provider)) {
                return false;
            }
            $this->accounts->persist((string)$node->name);
            AuditLog::event('account_unlinked', [
                'user' => (string)$node->name,
                'provider' => $provider,
                'subject' => explode('|', $previous, 2)[1] ?? '',
                'by' => $by,
            ], LOG_WARNING);
            return true;
        });
        if ($removed) {
            SessionRegistry::destroyWhere(
                fn(array $e) => ($e['username'] ?? '') === $username && ($e['provider'] ?? '') === $provider,
                'unlinked'
            );
        }
        return $removed;
    }

    /**
     * Every binding on every account, for the page that manages them.
     *
     * @return array<int,array{user:string,uid:string,provider:string,subject:string,privileged:bool,disabled:bool,last_login:int}>
     */
    public function all(): array
    {
        $rows = [];
        foreach ($this->accounts->users() as $node) {
            foreach ($this->accounts->subjectBindings($node) as $binding) {
                [$provider, $subject] = array_pad(explode('|', $binding, 2), 2, '');
                $rows[] = [
                    'user' => (string)$node->name,
                    'uid' => (string)$node->uid,
                    'provider' => $provider,
                    'subject' => $subject,
                    'privileged' => $this->accounts->isPrivileged($node),
                    'disabled' => !empty((string)($node->disabled ?? '')),
                    'last_login' => LastLogin::of($node) ?? 0,
                ];
            }
        }
        usort($rows, fn($a, $b) => [$a['user'], $a['provider']] <=> [$b['user'], $b['provider']]);
        return $rows;
    }

    /** @return string[] the SSO authentication servers an account can be linked to */
    public static function providers(): array
    {
        $out = [];
        foreach ((Config::getInstance()->object()->system->authserver ?? []) as $server) {
            if (in_array((string)$server->type, ['oidc', 'saml', 'jwt'], true)) {
                $out[] = (string)$server->name;
            }
        }
        return $out;
    }

    private static function assertProvider(string $provider): void
    {
        if (!in_array($provider, self::providers(), true)) {
            throw new \RuntimeException("'" . $provider . "' is not an SSO authentication server");
        }
    }

    private function account(string $username): \SimpleXMLElement
    {
        $node = $this->accounts->findByName($username);
        if ($node === null) {
            throw new \RuntimeException("no local account named '" . $username . "'");
        }
        if ($this->accounts->sharesUid($node)) {
            // A binding is kept per uid: on a shared one it would bind both accounts.
            throw new \RuntimeException(sprintf(
                "'%s' shares uid %s with another account; give one of them a uid of its own first",
                $username,
                (string)$node->uid
            ));
        }
        return $node;
    }
}
