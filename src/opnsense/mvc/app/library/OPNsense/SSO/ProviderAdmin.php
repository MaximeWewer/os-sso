<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Core\Config;

/**
 * The SSO authentication servers, managed as data -- what /api/sso/servers serves.
 *
 * Core keeps authentication servers in the legacy System ▸ Access ▸ Servers page and
 * offers no API for them, so a firewall fleet run from Ansible or Terraform could
 * script everything about os-sso except the providers themselves. This writes the same
 * <system><authserver> entries that page writes, through the same rules: the fields
 * are the ones each server type declares (getConfigurationOptions), each value goes
 * through that field's own validator, defaults apply as on the page, and the name
 * follows the page's pattern and stays unique.
 *
 * What it adds on purpose:
 *   - secrets (client secret, private keys, SCIM token) are never read back: a get
 *     shows MASK when one is set, and MASK sent back keeps the stored value;
 *   - a server cannot be renamed or change type, because accounts, VPN profiles and
 *     portal zones refer to it by name and its fields by type;
 *   - a server still referenced by an os-sso VPN profile or a captive-portal zone is
 *     not deleted out from under it;
 *   - every change is an audit event naming who made it.
 *
 * Only the oidc, saml and jwt types: the others belong to core.
 */
final class ProviderAdmin
{
    public const TYPES = ['oidc' => \OPNsense\Auth\SsoOidc::class, 'saml' => \OPNsense\Auth\SsoSaml::class, 'jwt' => \OPNsense\Auth\SsoJwt::class];

    /** Never returned by a read. */
    public const SECRET_FIELDS = ['sso_client_secret', 'sso_private_key', 'sso_mtls_key', 'sso_sp_key', 'sso_scim_token'];

    /** Stands for a stored secret in a read, and means "keep it" in a write. */
    public const MASK = '********';

    /** Core's own rule for a server name (system_authservers.php). */
    private const NAME_PATTERN = '/^[a-z0-9_\+\-.\s]+$/i';

    /**
     * Every SSO server, briefly.
     *
     * @return array<int,array{name:string,type:string,services:string}>
     */
    public function search(): array
    {
        $out = [];
        foreach ($this->servers() as $server) {
            $out[] = [
                'name' => (string)$server->name,
                'type' => (string)$server->type,
                'services' => (string)($server->sso_services ?? ''),
            ];
        }
        return $out;
    }

    /**
     * One server with every field its type declares, secrets masked; null when there
     * is no SSO server of that name.
     *
     * @return array<string,string>|null
     */
    public function get(string $name): ?array
    {
        $server = $this->find($name);
        if ($server === null) {
            return null;
        }
        $type = (string)$server->type;
        $out = ['name' => (string)$server->name, 'type' => $type];
        foreach (array_keys($this->fields($type)) as $key) {
            $value = (string)($server->{$key} ?? '');
            $out[$key] = in_array($key, self::SECRET_FIELDS, true) && $value !== '' ? self::MASK : $value;
        }
        return $out;
    }

    /**
     * The fields a type takes: what to send, what kind of value, and what it does.
     *
     * @return array<string,array{label:string,kind:string,default:string,secret:bool,help:string}>|null
     */
    public function schema(string $type): ?array
    {
        if (!isset(self::TYPES[$type])) {
            return null;
        }
        $out = [];
        foreach ($this->fields($type) as $key => $field) {
            $out[$key] = [
                'label' => (string)($field['name'] ?? $key),
                'kind' => ($field['type'] ?? 'text') === 'checkbox' ? 'boolean' : 'string',
                'default' => (string)($field['default'] ?? ''),
                'secret' => in_array($key, self::SECRET_FIELDS, true),
                'help' => trim(html_entity_decode(strip_tags((string)($field['help'] ?? '')), ENT_QUOTES)),
            ];
        }
        return $out;
    }

    /**
     * Add a server.
     *
     * @param array<string,mixed> $input name, type and any of the type's fields
     * @return array{status:string,validations?:array<string,string>}
     */
    public function add(array $input, string $by): array
    {
        $type = (string)($input['type'] ?? '');
        $name = trim((string)($input['name'] ?? ''));
        $errors = [];
        if (!isset(self::TYPES[$type])) {
            $errors['type'] = sprintf(gettext('The type must be one of: %s.'), implode(', ', array_keys(self::TYPES)));
            return ['status' => 'failed', 'validations' => $errors];
        }
        if ($name === '') {
            $errors['name'] = gettext('A server name must be provided.');
        } elseif (!preg_match(self::NAME_PATTERN, $name) || strlen($name) > 128) {
            $errors['name'] = gettext('Invalid server name given.');
        } elseif ($this->nameTaken($name)) {
            $errors['name'] = gettext('An authentication server with the same name already exists.');
        }

        // Defaults first, as the page pre-fills them; then what was sent.
        $values = [];
        foreach ($this->fields($type) as $key => $field) {
            $default = (string)($field['default'] ?? '');
            $values[$key] = $default !== '' && $default !== '0' ? $default : '';
        }
        $errors += $this->merge($type, $values, $input, []);
        if ($errors !== []) {
            return ['status' => 'failed', 'validations' => $errors];
        }

        return ConfigLock::with(function () use ($type, $name, $values, $by) {
            if ($this->nameTaken($name)) {
                return ['status' => 'failed', 'validations' => [
                    'name' => gettext('An authentication server with the same name already exists.'),
                ]];
            }
            $node = Config::getInstance()->object()->system->addChild('authserver');
            $node->addChild('refid', uniqid());
            $node->addChild('type', $type);
            $node->addChild('name', $this->xml($name));
            foreach ($values as $key => $value) {
                $node->addChild($key, $this->xml($value));
            }
            $this->save(sprintf('os-sso: authentication server "%s" added through the API', $name));
            AuditLog::event('provider_added', ['provider' => $name, 'type' => $type, 'by' => $by], LOG_WARNING);
            return ['status' => 'ok'];
        });
    }

    /**
     * Change some fields of a server; what is not sent stays as it is.
     *
     * @return array{status:string,validations?:array<string,string>}|null null: no such server
     */
    public function set(string $name, array $input, string $by): ?array
    {
        $server = $this->find($name);
        if ($server === null) {
            return null;
        }
        $type = (string)$server->type;
        $errors = [];
        if (array_key_exists('type', $input) && (string)$input['type'] !== $type) {
            $errors['type'] = gettext('The type of a server cannot change: delete it and add a new one.');
        }
        if (array_key_exists('name', $input) && trim((string)$input['name']) !== (string)$server->name) {
            $errors['name'] = gettext('A server cannot be renamed: accounts, VPN profiles and portal zones refer to it by name.');
        }
        $stored = [];
        foreach (array_keys($this->fields($type)) as $key) {
            $stored[$key] = (string)($server->{$key} ?? '');
        }
        $values = $stored;
        $errors += $this->merge($type, $values, $input, $stored);
        if ($errors !== []) {
            return ['status' => 'failed', 'validations' => $errors];
        }
        if ($values === $stored) {
            return ['status' => 'ok', 'changed' => false];
        }

        return ConfigLock::with(function () use ($name, $values, $stored, $by) {
            $server = $this->find($name);
            if ($server === null) {
                return null;
            }
            $changed = [];
            foreach ($values as $key => $value) {
                if ($value === $stored[$key]) {
                    continue;
                }
                unset($server->{$key});
                $server->addChild($key, $this->xml($value));
                $changed[] = $key;
            }
            $this->save(sprintf('os-sso: authentication server "%s" changed through the API', $name));
            AuditLog::event('provider_changed', [
                'provider' => $name,
                'fields' => implode(',', $changed),
                'by' => $by,
            ], LOG_WARNING);
            return ['status' => 'ok', 'changed' => true];
        });
    }

    /**
     * Remove a server, unless something still uses it.
     *
     * @return array{status:string,message?:string}|null null: no such server
     */
    public function delete(string $name, string $by): ?array
    {
        if ($this->find($name) === null) {
            return null;
        }
        $users = $this->usedBy($name);
        if ($users !== []) {
            return ['status' => 'failed', 'message' => sprintf(
                gettext('Still used by %s: change those first.'),
                implode(', ', $users)
            )];
        }
        return ConfigLock::with(function () use ($name, $by) {
            $system = Config::getInstance()->object()->system;
            $index = 0;
            foreach ($system->authserver as $server) {
                if ((string)$server->name === $name && isset(self::TYPES[(string)$server->type])) {
                    unset($system->authserver[$index]);
                    $this->save(sprintf('os-sso: authentication server "%s" deleted through the API', $name));
                    AuditLog::event('provider_deleted', ['provider' => $name, 'by' => $by], LOG_WARNING);
                    return ['status' => 'ok'];
                }
                $index++;
            }
            return null;
        });
    }

    /**
     * Fold $input into $values, validating each field the way the page does.
     *
     * @param array<string,string> $values in/out: the server's values
     * @param array<string,string> $stored what is saved now ('' for a new server)
     * @return array<string,string> field => message
     */
    private function merge(string $type, array &$values, array $input, array $stored): array
    {
        $fields = $this->fields($type);
        $errors = [];
        foreach ($input as $key => $value) {
            if ($key === 'name' || $key === 'type') {
                continue;
            }
            if (!isset($fields[$key])) {
                $errors[(string)$key] = gettext('Unknown field for this server type.');
                continue;
            }
            if (is_array($value)) {
                $value = implode(',', array_map('strval', $value));
            }
            if (($fields[$key]['type'] ?? 'text') === 'checkbox') {
                $value = self::truthy($value) ? '1' : '';
            } else {
                $value = (string)$value;
            }
            if ($value === self::MASK && in_array($key, self::SECRET_FIELDS, true)) {
                $value = $stored[$key] ?? '';
            }
            $values[$key] = $value;
        }
        // Every field, as the page does on save: a value that passed when it was stored
        // and fails a rule added since is reported too, rather than kept silently.
        foreach ($fields as $key => $field) {
            if (isset($errors[$key]) || empty($field['validate'])) {
                continue;
            }
            // As the page posts it: '' for a field left empty.
            $messages = (array)($field['validate'])($values[$key], $values);
            if ($messages !== []) {
                $errors[$key] = implode(' ', array_map('strval', $messages));
            }
        }
        return $errors;
    }

    /**
     * The fields a type declares that hold a value: the preset picker and the carriers
     * of the page's scripts are form furniture, not settings.
     *
     * @return array<string,array<string,mixed>>
     */
    private function fields(string $type): array
    {
        $class = self::TYPES[$type] ?? null;
        if ($class === null) {
            return [];
        }
        $out = [];
        foreach ((new $class())->getConfigurationOptions() as $key => $field) {
            if (str_starts_with((string)$key, '__') || str_ends_with((string)$key, '_preset')) {
                continue;
            }
            $out[(string)$key] = (array)$field;
        }
        return $out;
    }

    /**
     * What still refers to a server by name: os-sso VPN profiles and captive-portal
     * zones.
     *
     * @return string[]
     */
    private function usedBy(string $name): array
    {
        $cnf = Config::getInstance()->object();
        $out = [];
        foreach ($cnf->OPNsense->SSO->settings->vpn->profiles->profile ?? [] as $profile) {
            if ((string)$profile->provider === $name) {
                $out[] = sprintf(gettext('VPN web-auth profile "%s"'), (string)$profile->name);
            }
        }
        foreach ($cnf->OPNsense->captiveportal->zones->zone ?? [] as $zone) {
            $servers = array_map('trim', explode(',', (string)$zone->authservers));
            if (in_array($name, $servers, true)) {
                $out[] = sprintf(gettext('captive-portal zone "%s"'), (string)$zone->description);
            }
        }
        return $out;
    }

    /** @return \SimpleXMLElement[] */
    private function servers(): array
    {
        $out = [];
        foreach ((Config::getInstance()->object()->system->authserver ?? []) as $server) {
            if (isset(self::TYPES[(string)$server->type])) {
                $out[] = $server;
            }
        }
        return $out;
    }

    private function find(string $name): ?\SimpleXMLElement
    {
        foreach ($this->servers() as $server) {
            if ((string)$server->name === $name) {
                return $server;
            }
        }
        return null;
    }

    /** Any server, SSO or not, already has this name (core's Local Database included). */
    private function nameTaken(string $name): bool
    {
        if (strcasecmp($name, 'Local Database') === 0) {
            return true;
        }
        foreach ((Config::getInstance()->object()->system->authserver ?? []) as $server) {
            if ((string)$server->name === $name) {
                return true;
            }
        }
        return false;
    }

    private function save(string $description): void
    {
        Config::getInstance()->save(['description' => $description]);
    }

    private function xml(string $value): string
    {
        return htmlspecialchars(LocalAccountWriter::xmlText($value), ENT_XML1);
    }

    private static function truthy($value): bool
    {
        if (is_bool($value)) {
            return $value;
        }
        return in_array(strtolower(trim((string)$value)), ['1', 'true', 'yes', 'on'], true);
    }
}
