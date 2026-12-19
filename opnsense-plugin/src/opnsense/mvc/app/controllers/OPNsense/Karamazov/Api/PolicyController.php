<?php

/*
 * Copyright (C) 2026 Karamazov NGFW Contributors
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\Karamazov\Api;

use OPNsense\Karamazov\YaraValidator;
use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

if (!class_exists(YaraValidator::class)) {
    require_once dirname(__DIR__, 4) . '/models/OPNsense/Karamazov/YaraValidator.php';
}

/**
 * Policy self-test, ML rollback, feed update/rollback, and YARA validator API.
 */
class PolicyController extends ApiControllerBase
{
    private const MAX_YARA_BYTES = 65536;
    private const ALLOWED_ML_TARGETS = ['previous', 'factory-default'];

    /**
     * Decode JSON output returned by configd script_output actions.
     *
     * @return array<string, mixed>
     */
    private function decodeJsonOrError(?string $raw, string $fallbackError): array
    {
        $decoded = json_decode((string)$raw, true);
        if (is_array($decoded)) {
            return $decoded;
        }
        return [
            'ok' => false,
            'error' => $fallbackError,
        ];
    }

    /**
     * Validate that a request parameter is a non-boolean scalar and return trimmed string.
     */
    private function requireScalarString($value): ?string
    {
        return (is_scalar($value) && !is_bool($value)) ? trim((string)$value) : null;
    }

    /**
     * Validate custom YARA rules for size, structure, safety, and anchoring guards.
     *
     * @return array<string, mixed>
     */
    private function validateYaraSource(string $source): array
    {
        return YaraValidator::validate($source);
    }

    /**
     * Execute Karamazov configuration, model SHA-256, YARA, and SQLite WAL self-test.
     *
     * @return array<string, mixed>
     */
    public function selfTestAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('POST request required')];
        }

        $backend = new Backend();
        $raw = $backend->configdpRun('karamazov policy selftest');
        return $this->decodeJsonOrError($raw, gettext('Failed to execute Karamazov self-test.'));
    }

    public function snapshotAction(): array
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => gettext('POST request required')];
        }
        $this->throwReadOnly();
        return $this->decodeJsonOrError(
            (new Backend())->configdpRun('karamazov policy snapshot'),
            gettext('Could not create a configuration snapshot.')
        );
    }

    public function listSnapshotsAction(): array
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => gettext('POST request required')];
        }
        return $this->decodeJsonOrError(
            (new Backend())->configdpRun('karamazov policy listsnapshots'),
            gettext('Could not list configuration snapshots.')
        );
    }

    public function rollbackAction(): array
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => gettext('POST request required')];
        }
        $this->throwReadOnly();
        $raw = $this->request->getPost('snapshot_id');
        $id = $this->requireScalarString($raw);
        if ($id === null || $id !== $raw || str_contains($id, '..')
            || !preg_match('/\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\z/', $id)) {
            return ['ok' => false, 'error' => gettext('Invalid snapshot ID.')];
        }
        return $this->decodeJsonOrError(
            (new Backend())->configdpRun('karamazov policy rollback', [$id]),
            gettext('Restore failed. Verify the snapshot and current files before retrying.')
        );
    }

    /**
     * Roll back active.karamazovml to previous or factory-default.
     *
     * @return array<string, mixed>
     */
    public function mlRollbackAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('POST request required')];
        }
        $this->throwReadOnly();

        $rawTarget = $this->request->getPost('target');
        if ($rawTarget === null) {
            $target = 'previous';
        } else {
            $target = $this->requireScalarString($rawTarget);
            if ($target === null) {
                return [
                    'ok' => false,
                    'result' => 'failed',
                    'error' => gettext('ML rollback target must be previous or factory-default.'),
                ];
            }
            if ($target === '') {
                $target = 'previous';
            }
        }
        if (!in_array($target, self::ALLOWED_ML_TARGETS, true)) {
            return [
                'ok' => false,
                'result' => 'failed',
                'error' => gettext('ML rollback target must be previous or factory-default.'),
            ];
        }

        $backend = new Backend();
        $raw = $backend->configdpRun('karamazov policy mlrollback', [$target]);
        return $this->decodeJsonOrError($raw, gettext('Failed to execute ML model rollback.'));
    }

    /**
     * Trigger atomic HTTPS threat feed download, preflight verification, and swap.
     *
     * @return array<string, mixed>
     */
    public function updateFeedsAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('POST request required')];
        }
        $this->throwReadOnly();

        if (method_exists($this, 'sessionClose')) {
            $this->sessionClose();
        }

        $backend = new Backend();
        $raw = $backend->configdpRun('karamazov updatefeeds');
        return $this->decodeJsonOrError($raw, gettext('Failed to update threat feeds.'));
    }

    /**
     * Roll back threat intelligence feeds to the previous verified snapshot.
     *
     * @return array<string, mixed>
     */
    public function rollbackFeedsAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('POST request required')];
        }
        $this->throwReadOnly();

        $backend = new Backend();
        $raw = $backend->configdpRun('karamazov rollbackfeeds');
        return $this->decodeJsonOrError($raw, gettext('Failed to roll back threat feeds.'));
    }

    /**
     * Validate custom YARA rules from the Web UI before persisting to configuration.
     *
     * @return array<string, mixed>
     */
    public function validateYaraAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('POST request required')];
        }

        $rules = $this->request->getPost('rules');
        if ($rules === null) {
            $rules = $this->request->getPost('customYaraRules');
        }
        if ($rules === null) {
            return $this->validateYaraSource('');
        }
        $rulesStr = $this->requireScalarString($rules);
        if ($rulesStr === null) {
            return [
                'ok' => false,
                'rule_count' => 0,
                'rules' => [],
                'errors' => [gettext('Custom YARA rule text must be a scalar string.')],
            ];
        }
        if (strlen($rulesStr) > self::MAX_YARA_BYTES) {
            return [
                'ok' => false,
                'rule_count' => 0,
                'rules' => [],
                'errors' => [gettext('Custom YARA rules exceed the 64 KiB (65536 byte) limit.')],
            ];
        }
        return $this->validateYaraSource($rulesStr);
    }
}
