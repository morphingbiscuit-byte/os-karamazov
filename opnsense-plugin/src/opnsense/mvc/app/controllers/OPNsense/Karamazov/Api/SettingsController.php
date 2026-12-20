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
use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Config;

if (!class_exists(YaraValidator::class)) {
    require_once dirname(__DIR__, 4) . '/models/OPNsense/Karamazov/YaraValidator.php';
}

/**
 * Configuration and Active DPI rule CRUD API controller for Karamazov NGFW.
 */
class SettingsController extends ApiMutableModelControllerBase
{
    protected static $internalModelName = 'karamazov';
    protected static $internalModelClass = 'OPNsense\Karamazov\Karamazov';

    private const SECRET_MASK = '********';

    /**
     * Retrieve Karamazov model settings with sensitive API keys masked.
     *
     * @return array<string, mixed>
     */
    public function getAction()
    {
        $result = parent::getAction();
        if (
            is_array($result) &&
            isset($result['karamazov']['antivirus']['vtApiKey']) &&
            trim((string)$result['karamazov']['antivirus']['vtApiKey']) !== ''
        ) {
            $result['karamazov']['antivirus']['vtApiKey'] = self::SECRET_MASK;
        }
        return $result;
    }

    /**
     * Validate and save Karamazov settings while preserving masked secrets when unchanged.
     *
     * @return array<string, mixed>
     */
    public function setAction()
    {
        if (!$this->request->isPost()) {
            return [
                'result' => 'failed',
                'error' => gettext('POST request required'),
            ];
        }

        if ($this->request->hasPost(static::$internalModelName)) {
            $postData = $this->request->getPost(static::$internalModelName);
            if (
                is_array($postData) &&
                isset($postData['antivirus']) &&
                is_array($postData['antivirus']) &&
                array_key_exists('customYaraRules', $postData['antivirus'])
            ) {
                $rawCustomYara = $postData['antivirus']['customYaraRules'];
                if ($rawCustomYara !== null) {
                    if (!is_scalar($rawCustomYara) || is_bool($rawCustomYara)) {
                        return [
                            'result' => 'failed',
                            'validations' => [
                                'karamazov.antivirus.customYaraRules' => gettext('Invalid custom YARA rules payload.'),
                            ],
                        ];
                    }
                    $yaraText = (string)$rawCustomYara;
                    if (trim($yaraText) !== '') {
                        $yaraCheck = YaraValidator::validate($yaraText);
                        if (empty($yaraCheck['ok'])) {
                            return [
                                'result' => 'failed',
                                'validations' => [
                                    'karamazov.antivirus.customYaraRules' => implode('; ', $yaraCheck['errors']),
                                ],
                            ];
                        }
                    }
                }
            }
            if (
                is_array($postData) &&
                isset($postData['antivirus']) &&
                is_array($postData['antivirus']) &&
                array_key_exists('vtApiKey', $postData['antivirus']) &&
                $postData['antivirus']['vtApiKey'] === self::SECRET_MASK
            ) {
                Config::getInstance()->lock();
                $mdl = $this->getModel();
                unset($postData['antivirus']['vtApiKey']);
                $mdl->setNodes($postData);
                $result = $this->validate();
                if (empty($result['validations'])) {
                    $this->save();
                    return ['result' => 'saved'];
                }
                $result['result'] = 'failed';
                return $result;
            }
        }

        return parent::setAction();
    }

    /**
     * Search Active DPI policy rules for Tabulator UIBootgrid.
     *
     * @return array<string, mixed>
     */
    public function searchDpiRulesAction()
    {
        return $this->searchBase(
            'dpiRules.rule',
            [
                'enabled',
                'sid',
                'protocol',
                'pattern',
                'action',
                'priority',
                'vlanId',
                'minRisk',
                'description',
            ],
            'priority'
        );
    }

    /**
     * Fetch one Active DPI policy rule by UUID (or defaults when null).
     *
     * @return array<string, mixed>
     */
    public function getDpiRuleAction($uuid = null)
    {
        return $this->getBase('dpiRule', 'dpiRules.rule', $uuid);
    }

    /**
     * Add a new Active DPI policy rule.
     *
     * @return array<string, mixed>
     */
    public function addDpiRuleAction()
    {
        if (!$this->request->isPost()) {
            return [
                'result' => 'failed',
                'error' => gettext('POST request required'),
            ];
        }
        return $this->addBase('dpiRule', 'dpiRules.rule');
    }

    /**
     * Update an existing Active DPI policy rule by UUID.
     *
     * @return array<string, mixed>
     */
    public function setDpiRuleAction($uuid)
    {
        if (!$this->request->isPost()) {
            return [
                'result' => 'failed',
                'error' => gettext('POST request required'),
            ];
        }
        return $this->setBase('dpiRule', 'dpiRules.rule', $uuid);
    }

    /**
     * Delete an Active DPI policy rule by UUID.
     *
     * @return array<string, mixed>
     */
    public function delDpiRuleAction($uuid)
    {
        if (!$this->request->isPost()) {
            return [
                'result' => 'failed',
                'error' => gettext('POST request required'),
            ];
        }
        return $this->delBase('dpiRules.rule', $uuid);
    }

    /**
     * Toggle an Active DPI policy rule enabled state by UUID.
     *
     * @return array<string, mixed>
     */
    public function toggleDpiRuleAction($uuid, $enabled = null)
    {
        if (!$this->request->isPost()) {
            return [
                'result' => 'failed',
                'error' => gettext('POST request required'),
            ];
        }
        return $this->toggleBase('dpiRules.rule', $uuid, $enabled);
    }

    /**
     * Search user-defined zones for the Zones grid.
     *
     * @return array<string, mixed>
     */
    public function searchZonesAction()
    {
        return $this->searchBase(
            'zones.zone',
            ['enabled', 'name', 'interfaces', 'mode', 'icap', 'description'],
            'name'
        );
    }

    /**
     * Fetch one zone by UUID (or defaults when null).
     *
     * @return array<string, mixed>
     */
    public function getZoneAction($uuid = null)
    {
        return $this->getBase('zone', 'zones.zone', $uuid);
    }

    /**
     * Add a zone.
     *
     * @return array<string, mixed>
     */
    public function addZoneAction()
    {
        if (!$this->request->isPost()) {
            return [
                'result' => 'failed',
                'error' => gettext('POST request required'),
            ];
        }
        return $this->addBase('zone', 'zones.zone');
    }

    /**
     * Update a zone by UUID.
     *
     * @return array<string, mixed>
     */
    public function setZoneAction($uuid)
    {
        if (!$this->request->isPost()) {
            return [
                'result' => 'failed',
                'error' => gettext('POST request required'),
            ];
        }
        return $this->setBase('zone', 'zones.zone', $uuid);
    }

    /**
     * Delete a zone by UUID.
     *
     * @return array<string, mixed>
     */
    public function delZoneAction($uuid)
    {
        if (!$this->request->isPost()) {
            return [
                'result' => 'failed',
                'error' => gettext('POST request required'),
            ];
        }
        return $this->delBase('zones.zone', $uuid);
    }

    /**
     * Toggle a zone's enabled state by UUID.
     *
     * @return array<string, mixed>
     */
    public function toggleZoneAction($uuid, $enabled = null)
    {
        if (!$this->request->isPost()) {
            return [
                'result' => 'failed',
                'error' => gettext('POST request required'),
            ];
        }
        return $this->toggleBase('zones.zone', $uuid, $enabled);
    }

    /**
     * Search the admin's own feeds.
     *
     * @return array<string, mixed>
     */
    public function searchCustomFeedsAction()
    {
        return $this->searchBase('custom.feed', ['enabled', 'name', 'url', 'type', 'description'], 'name');
    }

    /**
     * Fetch one custom feed by UUID (or defaults when null).
     *
     * @return array<string, mixed>
     */
    public function getCustomFeedAction($uuid = null)
    {
        return $this->getBase('feed', 'custom.feed', $uuid);
    }

    /**
     * Add a custom feed.
     *
     * @return array<string, mixed>
     */
    public function addCustomFeedAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed', 'error' => gettext('POST request required')];
        }
        return $this->addBase('feed', 'custom.feed');
    }

    /**
     * Update a custom feed by UUID.
     *
     * @return array<string, mixed>
     */
    public function setCustomFeedAction($uuid)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed', 'error' => gettext('POST request required')];
        }
        return $this->setBase('feed', 'custom.feed', $uuid);
    }

    /**
     * Delete a custom feed by UUID.
     *
     * @return array<string, mixed>
     */
    public function delCustomFeedAction($uuid)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed', 'error' => gettext('POST request required')];
        }
        return $this->delBase('custom.feed', $uuid);
    }

    /**
     * Toggle a custom feed's enabled state by UUID.
     *
     * @return array<string, mixed>
     */
    public function toggleCustomFeedAction($uuid, $enabled = null)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed', 'error' => gettext('POST request required')];
        }
        return $this->toggleBase('custom.feed', $uuid, $enabled);
    }
}
