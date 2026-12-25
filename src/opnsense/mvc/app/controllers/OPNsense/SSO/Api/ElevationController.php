<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\SSO\Elevation;

/**
 * /api/sso/elevation/* -- the signed-in user's own elevation: what they can step up
 * with, what they hold and until when, and ending it early.
 *
 * Behind its own privilege (System: Access: SSO elevation), given to the users who may
 * step up. It grants nothing by itself: stepping up takes a fresh authentication at the
 * provider's step-up context, and every call here acts on the caller's account only.
 */
class ElevationController extends ApiControllerBase
{
    /** GET /api/sso/elevation/status */
    public function statusAction()
    {
        return [
            'user' => $this->caller(),
            'providers' => Elevation::providers(),
            'elevations' => Elevation::of($this->caller(), time()),
            'now' => time(),
        ];
    }

    /**
     * POST /api/sso/elevation/drop -- end the caller's elevations now.
     *
     * Open to a read-only account on purpose: all it can do is give up privileges of its
     * own before their time.
     */
    public function dropAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        return ['status' => 'ok', 'ended' => Elevation::drop($this->caller())];
    }

    /** The signed-in account ('' over an API key: elevation is a WebGUI matter). */
    private function caller(): string
    {
        return (string)($this->session->get('Username') ?? '');
    }
}
