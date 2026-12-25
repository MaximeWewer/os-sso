<?php

/*
 * Copyright (C) 2026 Maxime Wewer
 * SPDX-License-Identifier: BSD-2-Clause
 */

namespace OPNsense\SSO\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\SSO\AccountLinks;
use OPNsense\SSO\LocalAccountWriter;

/**
 * /api/sso/links/* -- which IdP identity owns which local account, set by hand.
 *
 * Behind its own privilege (System: Access: SSO account links), which os-sso counts as
 * an escalation: linking an identity to an account hands that account to whoever holds
 * the identity, administrators included.
 */
class LinksController extends ApiControllerBase
{
    /** GET /api/sso/links/list -- every link, plus what the form offers. */
    public function listAction()
    {
        $accounts = new LocalAccountWriter();
        $users = array_map(fn($n) => (string)$n->name, $accounts->users());
        sort($users);
        return [
            'links' => (new AccountLinks($accounts))->all(),
            'providers' => AccountLinks::providers(),
            'users' => $users,
        ];
    }

    /** POST /api/sso/links/link -- user, provider, subject. */
    public function linkAction()
    {
        return $this->change(fn(AccountLinks $links) => $links->link(
            (string)$this->request->getPost('user'),
            (string)$this->request->getPost('provider'),
            (string)$this->request->getPost('subject'),
            $this->actor()
        ));
    }

    /** POST /api/sso/links/unlink -- user, provider. */
    public function unlinkAction()
    {
        return $this->change(fn(AccountLinks $links) => $links->unlink(
            (string)$this->request->getPost('user'),
            (string)$this->request->getPost('provider'),
            $this->actor()
        ));
    }

    private function change(callable $apply): array
    {
        if (!$this->request->isPost()) {
            $this->response->setStatusCode(405, 'Method Not Allowed');
            return ['status' => 'failed', 'message' => gettext('POST required')];
        }
        // Core refuses a read-only account only where it saves a model itself: a write of
        // ours has to ask, and a link is what lets somebody into an account.
        $this->throwReadOnly();
        try {
            return ['status' => 'ok', 'changed' => (bool)$apply(new AccountLinks())];
        } catch (\RuntimeException $e) {
            // The operator's own input, refused: say why.
            $this->response->setStatusCode(400, 'Bad Request');
            return ['status' => 'failed', 'message' => $e->getMessage()];
        }
    }

    /** Who is calling: the session's user, or the owner of the API key. */
    private function actor(): string
    {
        return (string)($this->getUserName() ?? '');
    }
}
