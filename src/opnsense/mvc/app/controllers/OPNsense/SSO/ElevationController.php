<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Base\IndexController;

/** UI shell for System > Access > SSO Elevation; data from /api/sso/elevation/*. */
class ElevationController extends IndexController
{
    public function indexAction()
    {
        $this->view->title = gettext('SSO Elevation');
        $this->view->pick('OPNsense/SSO/elevation');
    }
}
