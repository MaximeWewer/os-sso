<?php

declare(strict_types=1);

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;
use OPNsense\SSO\VpnProfileAudit;

/**
 * Settings API for the OpenVPN web-auth profiles. The CRUD actions are the base class's
 * grid helpers; applying writes vpn.conf, reconciles managed OpenVPN instances, lets
 * core regenerate its runtime configuration when the managed directives changed.
 */
class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'settings';
    protected static $internalModelClass = 'OPNsense\SSO\Settings';

    /** GET /api/sso/settings/searchProfile */
    public function searchProfileAction()
    {
        return $this->searchBase(
            'vpn.profiles.profile',
            ['enabled', 'name', 'protocol', 'provider', 'openvpn_instance', 'host', 'timeout'],
            'name'
        );
    }

    /** GET /api/sso/settings/getProfile[/$uuid] */
    public function getProfileAction($uuid = null)
    {
        return $this->getBase('profile', 'vpn.profiles.profile', $uuid);
    }

    /** POST /api/sso/settings/addProfile */
    public function addProfileAction()
    {
        return $this->audited(fn() => $this->addBase('profile', 'vpn.profiles.profile'));
    }

    /** POST /api/sso/settings/setProfile/$uuid */
    public function setProfileAction($uuid)
    {
        return $this->audited(fn() => $this->setBase('profile', 'vpn.profiles.profile', $uuid));
    }

    /** POST /api/sso/settings/delProfile/$uuid */
    public function delProfileAction($uuid)
    {
        return $this->audited(fn() => $this->delBase('vpn.profiles.profile', $uuid));
    }

    /** POST /api/sso/settings/toggleProfile/$uuid */
    public function toggleProfileAction($uuid, $enabled = null)
    {
        return $this->audited(fn() => $this->toggleBase('vpn.profiles.profile', $uuid, $enabled));
    }

    /** Run one of the grid helpers, and log what it changed in the saved profiles. */
    private function audited(callable $action): array
    {
        $before = VpnProfileAudit::snapshot();
        $result = $action();
        VpnProfileAudit::report($before, VpnProfileAudit::snapshot(), (string)($this->getUserName() ?? ''));
        return $result;
    }

    /** POST /api/sso/settings/reconfigure -- apply profiles and their OpenVPN wiring. */
    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            $this->response->setStatusCode(405, 'Method Not Allowed');
            return ['status' => 'failed', 'message' => gettext('POST required')];
        }
        $this->throwReadOnly(); // it rewrites the managed OpenVPN instances
        $backend = new Backend();
        $templateOutput = trim((string)$backend->configdRun('template reload OPNsense/SSO'));
        if ($templateOutput !== 'OK') {
            return ['status' => 'failed', 'output' => $templateOutput];
        }

        $syncOutput = trim((string)$backend->configdRun('sso sync_openvpn'));
        if (preg_match('/^(OK|PARTIAL): changed=([01]) managed=\d+ held=(\d+)(?:; .*)?$/D', $syncOutput, $sync) !== 1) {
            return ['status' => 'failed', 'output' => $syncOutput];
        }

        if ($sync[2] === '1') {
            $backend->configdRun('openvpn configure');
        }

        return [
            'status' => $sync[1] === 'OK' ? 'ok' : 'failed',
            'output' => $syncOutput,
            // Instances no enabled profile covers any more: they refuse every login.
            'held' => (int)$sync[3],
        ];
    }
}
