<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\SSO\ProviderAdmin;

/**
 * The SSO authentication servers through the API, for Ansible, Terraform and friends:
 * core has no API for System ▸ Access ▸ Servers. The rules live in ProviderAdmin; this
 * only maps the routes.
 *
 *   GET  /api/sso/servers/search
 *   GET  /api/sso/servers/schema/{type}
 *   GET  /api/sso/servers/get/{name}
 *   POST /api/sso/servers/add           {"server": {"type": "oidc", "name": "…", …}}
 *   POST /api/sso/servers/set/{name}    {"server": {…only the fields to change…}}
 *   POST /api/sso/servers/del/{name}
 *
 * Behind its own privilege, which os-sso counts as an escalation: a server's group
 * mapping can make anyone it signs in an administrator.
 */
class ServersController extends ApiControllerBase
{
    /** GET /api/sso/servers/search */
    public function searchAction()
    {
        return ['servers' => (new ProviderAdmin())->search()];
    }

    /** GET /api/sso/servers/schema/{type} -- the fields a server type takes. */
    public function schemaAction($type = null)
    {
        $schema = (new ProviderAdmin())->schema((string)$type);
        if ($schema === null) {
            return $this->notFound(gettext('unknown server type'));
        }
        return ['type' => (string)$type, 'fields' => $schema];
    }

    /** GET /api/sso/servers/get/{name} */
    public function getAction($name = null)
    {
        $server = (new ProviderAdmin())->get($this->name($name));
        return $server === null ? $this->notFound() : ['server' => $server];
    }

    /** POST /api/sso/servers/add */
    public function addAction()
    {
        if (($refused = $this->refuseWrite()) !== null) {
            return $refused;
        }
        return (new ProviderAdmin())->add($this->input(), $this->by());
    }

    /** POST /api/sso/servers/set/{name} */
    public function setAction($name = null)
    {
        if (($refused = $this->refuseWrite()) !== null) {
            return $refused;
        }
        return (new ProviderAdmin())->set($this->name($name), $this->input(), $this->by()) ?? $this->notFound();
    }

    /** POST /api/sso/servers/del/{name} */
    public function delAction($name = null)
    {
        if (($refused = $this->refuseWrite()) !== null) {
            return $refused;
        }
        return (new ProviderAdmin())->delete($this->name($name), $this->by()) ?? $this->notFound();
    }

    /** POST only, and not for an account marked read-only. */
    private function refuseWrite(): ?array
    {
        if (!$this->request->isPost()) {
            $this->response->setStatusCode(405, 'Method Not Allowed');
            return ['status' => 'failed', 'message' => gettext('POST required')];
        }
        $this->throwReadOnly();
        return null;
    }

    /** @return array<string,mixed> the "server" object of the request body */
    private function input(): array
    {
        $server = $this->request->getPost('server');
        return is_array($server) ? $server : [];
    }

    /** A name from the URL: spaces and the like arrive encoded. */
    private function name($name): string
    {
        return rawurldecode((string)$name);
    }

    private function by(): string
    {
        return (string)($this->getUserName() ?? '');
    }

    private function notFound(?string $message = null): array
    {
        $this->response->setStatusCode(404, 'Not Found');
        return ['status' => 'failed', 'message' => $message ?? gettext('no SSO authentication server of that name')];
    }
}
