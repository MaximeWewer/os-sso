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
    /** @return array{key:string,secret:string} */
    public static function mint(string $username): array
    {
        return ConfigLock::with(function () use ($username) {
            Config::getInstance()->forceReload();
            $model = new \OPNsense\Auth\User();
            $user = $model->getUserByName($username);
            if ($user === null) {
                throw new \RuntimeException(sprintf("SSO: no account '%s' to give an API key", $username));
            }
            $key = $user->apikeys->add();
            $model->serializeToConfig(false, true);
            Config::getInstance()->save();
            return $key;
        });
    }

    /** Delete one key of an account. @return bool whether it was there */
    public static function revoke(string $username, string $key): bool
    {
        return (bool)ConfigLock::with(function () use ($username, $key) {
            Config::getInstance()->forceReload();
            $model = new \OPNsense\Auth\User();
            $user = $model->getUserByName($username);
            if ($user === null || !$user->apikeys->del($key)) {
                return false;
            }
            $model->serializeToConfig(false, true);
            Config::getInstance()->save();
            return true;
        });
    }
}
