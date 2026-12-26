<?php

/**
 * Copyright (C) 2026 Karamazov NGFW Contributors
 * All rights reserved.
 */

namespace OPNsense\Karamazov\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

/**
 * The training data that the user agreed to share: the next report, deletion and an invitation.
 */
class TrainingController extends ApiControllerBase
{
    /**
     * @return array<string, mixed>
     */
    private function ask(string $action, array $params = []): array
    {
        $decoded = json_decode((string)(new Backend())->configdpRun($action, $params), true);
        return is_array($decoded) ? $decoded : ['ok' => false, 'error' => gettext('The training data job did not answer.')];
    }

    /**
     * The next report, decoded from the bytes that are sent.
     *
     * @return array<string, mixed>
     */
    public function previewAction()
    {
        return $this->ask('karamazov training preview');
    }

    /**
     * Delete the training data here and on the server.
     *
     * @return array<string, mixed>
     */
    public function deleteAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => gettext('POST request required')];
        }
        $this->throwReadOnly();
        return $this->ask('karamazov training delete');
    }

    /**
     * Use an invitation code.
     *
     * @return array<string, mixed>
     */
    public function joinAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => gettext('POST request required')];
        }
        $this->throwReadOnly();
        $code = $this->request->getPost('code');
        if (!is_string($code) || !preg_match('/^[A-Za-z0-9-]{26,40}$/D', $code)) {
            return ['ok' => false, 'error' => gettext('This is not an invitation code.')];
        }
        return $this->ask('karamazov training join', [$code]);
    }
}
