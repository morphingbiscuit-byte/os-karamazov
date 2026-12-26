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

use OPNsense\Karamazov\Karamazov;
use OPNsense\Karamazov\RulesBundle;
use OPNsense\Karamazov\YaraValidator;
use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;

if (!class_exists(YaraValidator::class)) {
    require_once dirname(__DIR__, 4) . '/models/OPNsense/Karamazov/YaraValidator.php';
}
if (!class_exists(RulesBundle::class)) {
    require_once dirname(__DIR__, 4) . '/models/OPNsense/Karamazov/RulesBundle.php';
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

    /**
     * Report which lines of the saved Rules page lists would be used or skipped.
     *
     * @return array<string, mixed>
     */
    public function checkCustomListsAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('POST request required')];
        }
        $this->throwReadOnly();
        $backend = new Backend();
        // The check covers what was just saved, not the last Apply. Rendered apart, so that no service uses it yet.
        $backend->configdpRun('template reload', ['OPNsense/KaramazovCheck']);
        $raw = $backend->configdpRun('karamazov custom check');
        return $this->decodeJsonOrError($raw, gettext('Failed to check the custom lists.'));
    }

    /**
     * Export the admin's own lists, feeds and DPI rules as one portable file.
     *
     * @return array<string, mixed>
     */
    public function exportRulesAction()
    {
        $mdl = new Karamazov();
        $lists = [];
        foreach (RulesBundle::LISTS as $key => $field) {
            $lists[$key] = $key === 'yara' ? (string)$mdl->antivirus->customYaraRules : (string)$mdl->custom->$field;
        }
        $rowsOf = function ($arrayField, array $fields): array {
            $rows = [];
            foreach ($arrayField->iterateItems() as $node) {
                $row = [];
                foreach ($fields as $f) {
                    $row[$f] = (string)$node->$f;
                }
                $rows[] = $row;
            }
            return $rows;
        };
        return [
            'schema' => RulesBundle::SCHEMA,
            'exported_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'lists' => $lists,
            'feeds' => $rowsOf($mdl->custom->feed, RulesBundle::FEED_FIELDS),
            'dpiRules' => $rowsOf($mdl->dpiRules->rule, RulesBundle::DPI_FIELDS),
        ];
    }

    /**
     * Import a rules file. mode=merge adds what is new; mode=replace swaps the lists, feeds and DPI rules the file has.
     * Nothing is saved unless the whole result passes the model validation. Apply afterwards.
     *
     * @return array<string, mixed>
     */
    public function importRulesAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('POST request required')];
        }
        $this->throwReadOnly();
        $raw = $this->request->getPost('bundle');
        $mode = $this->requireScalarString($this->request->getPost('mode')) ?? 'merge';
        if (!is_string($raw) || !in_array($mode, ['merge', 'replace'], true)) {
            return ['ok' => false, 'result' => 'failed', 'errors' => [gettext('Send the file contents and a mode of merge or replace.')]];
        }
        $parsed = RulesBundle::parse($raw);
        if (!$parsed['ok']) {
            return ['ok' => false, 'result' => 'failed', 'errors' => $parsed['errors']];
        }
        $bundle = $parsed['bundle'];

        Config::getInstance()->lock();
        $mdl = new Karamazov();
        $summary = ['mode' => $mode, 'lists' => [], 'feeds_added' => 0, 'feeds_skipped' => 0, 'dpi_added' => 0, 'dpi_skipped' => 0];

        foreach ($bundle['lists'] as $key => $text) {
            $node = $key === 'yara' ? $mdl->antivirus->customYaraRules : $mdl->custom->{RulesBundle::LISTS[$key]};
            if ($mode === 'replace') {
                $value = $text;
            } else {  // rules share lines such as "condition:", so they are not merged line by line
                $value = $key === 'yara' ? RulesBundle::mergeYara((string)$node, $text) : RulesBundle::mergeText((string)$node, $text);
            }
            if ($key === 'yara' && trim($value) !== '') {
                $yaraCheck = YaraValidator::validate($value);
                if (empty($yaraCheck['ok'])) {
                    return ['ok' => false, 'result' => 'failed', 'errors' => array_map('strval', $yaraCheck['errors'])];
                }
            }
            $node->setValue($value);
            $summary['lists'][] = $key;
        }

        foreach (['feeds' => [$mdl->custom->feed, 'name', 'feeds'], 'dpiRules' => [$mdl->dpiRules->rule, 'sid', 'dpi']] as $section => [$arrayField, $key, $label]) {
            if (!isset($bundle[$section]) || ($bundle[$section] === [] && $mode === 'merge')) {
                continue;
            }
            $existing = [];
            foreach (iterator_to_array($arrayField->iterateItems()) as $uuid => $node) {
                if ($mode === 'replace') {
                    $arrayField->del($uuid);
                } else {
                    $existing[] = (string)$node->$key;
                }
            }
            $picked = RulesBundle::newRows($bundle[$section], $existing, $key);
            foreach ($picked['add'] as $row) {
                $arrayField->Add()->setNodes($row);
            }
            $summary[$label . '_added'] = count($picked['add']);
            $summary[$label . '_skipped'] = $picked['skipped'];
        }

        $messages = [];
        foreach ($mdl->performValidation() as $msg) {
            $messages[] = $msg->getField() . ': ' . $msg->getMessage();
        }
        if ($messages !== []) {
            return ['ok' => false, 'result' => 'failed', 'errors' => array_slice($messages, 0, 50)];
        }
        $mdl->serializeToConfig();
        Config::getInstance()->save();
        return ['ok' => true, 'result' => 'saved'] + $summary;
    }
}
