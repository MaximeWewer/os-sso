<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Config;

/**
 * Core's own API keys of a local account, minted and deleted through core's user model,
 * as System > Access > Users does: the key and secret come out of core's generator and
 * the secret is stored crypt()ed by it, so the key works wherever any other does.
 */
final class ApiKeys
{
    /**
     * A new key, saved together with the record of when it ends (ApiKeyRecords).
     *
     * @return array{key:string,secret:string}
     */
    public static function mint(string $username, string $provider, int $expires): array
    {
        return ConfigLock::with(function () use ($username, $provider, $expires) {
            $model = new \OPNsense\Auth\User();
            $user = $model->getUserByName($username);
            if ($user === null) {
                throw new \RuntimeException(sprintf("SSO: no account '%s' to give an API key", $username));
            }
            $key = $user->apikeys->add();
            $model->serializeToConfig(false, true);
            // Looked up after the model wrote its nodes: it replaces the ones before.
            $node = (new LocalAccountWriter())->findByName($username);
            if ($node === null) {
                throw new \RuntimeException(sprintf("SSO: account '%s' went away while it was given an API key", $username));
            }
            ApiKeyRecords::stamp($node, (string)$key['key'], $provider, $expires);
            Config::getInstance()->save();
            return $key;
        });
    }

    /**
     * Take keys off whichever accounts hold them -- by the key, not by a name the account
     * may have changed since. The caller holds the config lock and saves.
     *
     * @param string[] $keys
     * @return string[] the ones that were there
     */
    public static function remove(array $keys): array
    {
        $model = new \OPNsense\Auth\User();
        $removed = [];
        foreach ($model->user->iterateItems() as $user) {
            foreach ($keys as $key) {
                if ($key !== '' && $user->apikeys->del($key)) {
                    $removed[] = $key;
                }
            }
        }
        if ($removed !== []) {
            $model->serializeToConfig(false, true);
        }
        return $removed;
    }
}
