<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO;

use OPNsense\Base\IndexController;

/** UI shell for System > Access > SSO Account Links; data from /api/sso/links/*. */
class LinksController extends IndexController
{
    public function indexAction()
    {
        $this->view->title = gettext('SSO Account Links');
        $this->view->pick('OPNsense/SSO/links');
    }
}
