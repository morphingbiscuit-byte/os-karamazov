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

namespace OPNsense\Karamazov;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;

if (!class_exists(YaraValidator::class)) {
    require_once __DIR__ . '/YaraValidator.php';
}

class Karamazov extends BaseModel
{
    /**
     * Enforce cross-field security invariants before persisting configuration.
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);

        // 1. Zones: unique names, UNZONED reserved, an interface belongs to one zone at most.
        $seenNames = [];
        $seenIfs = [];
        $icapZoneCount = 0;
        foreach ($this->zones->zone->iterateItems() as $zone) {
            $name = strtoupper(trim((string)$zone->name));
            if ($name === 'UNZONED') {
                $messages->appendMessage(new Message(
                    gettext('UNZONED is reserved for traffic outside every zone. Choose another name.'),
                    $zone->name->__reference
                ));
            } elseif ($name !== '' && isset($seenNames[$name])) {
                $messages->appendMessage(new Message(
                    sprintf(gettext('Zone name %s is already used.'), $name),
                    $zone->name->__reference
                ));
            }
            $seenNames[$name] = true;
            if ((string)$zone->enabled !== '1') {
                continue;
            }
            foreach (array_filter(explode(',', (string)$zone->interfaces)) as $ifName) {
                if (isset($seenIfs[$ifName]) && $seenIfs[$ifName] !== $name) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('Interface %s is already in zone %s.'), $ifName, $seenIfs[$ifName]),
                        $zone->interfaces->__reference
                    ));
                }
                $seenIfs[$ifName] = $name;
            }
            if ((string)$zone->icap === '1') {
                $icapZoneCount++;
            }
        }

        // karamazov-dpid reads 16 interfaces at most (CAPTURE_MAX in capture.h).
        if (count(array_filter(explode(',', (string)$this->zones->dpiInterface))) > 16) {
            $messages->appendMessage(new Message(
                gettext('Pick 16 interfaces at most for application detection.'),
                'zones.dpiInterface'
            ));
        }

        // ICAP decryption needs at least one zone that opted in; there is no implicit default zone.
        if ((string)$this->inspection->enableIcap === '1' && $icapZoneCount === 0) {
            $messages->appendMessage(new Message(
                gettext('Turn on web proxy scanning for at least one zone (Zones table) before enabling it here.'),
                'inspection.enableIcap'
            ));
        }

        // 2. Remote clamd host/port validation when clamdMode=remote.
        if ((string)$this->inspection->clamdMode === 'remote') {
            $host = trim((string)$this->inspection->clamdHost);
            if ($host === '') {
                $messages->appendMessage(new Message(
                    gettext('Remote clamd host is required when clamdMode is set to remote.'),
                    'inspection.clamdHost'
                ));
            } elseif (
                filter_var($host, FILTER_VALIDATE_IP) === false &&
                preg_match('/^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,126}[a-zA-Z0-9])?$/D', $host) !== 1
            ) {
                $messages->appendMessage(new Message(
                    gettext('Remote clamd host must be a valid IP address or hostname.'),
                    'inspection.clamdHost'
                ));
            }
        }

        // 3. Numeric range and ordering invariants.
        $mlThreshold = (int)(string)$this->general->mlThreshold;
        if ($mlThreshold < 1 || $mlThreshold > 99) {
            $messages->appendMessage(new Message(
                gettext('ML threshold must be between 1 and 99.'),
                'general.mlThreshold'
            ));
        }

        $memoryCapMb = (int)(string)$this->general->memoryCapMb;
        if ($memoryCapMb < 1024 || $memoryCapMb > 8192) {
            $messages->appendMessage(new Message(
                gettext('Memory cap must be between 1024 and 8192 MiB.'),
                'general.memoryCapMb'
            ));
        }

        $alertThresh = (int)(string)$this->heuristics->alertThreshold;
        $shortThresh = (int)(string)$this->heuristics->banShortThreshold;
        $longThresh = (int)(string)$this->heuristics->banLongThreshold;
        if (!($alertThresh < $shortThresh && $shortThresh <= $longThresh)) {
            $messages->appendMessage(new Message(
                gettext('Graduated response thresholds must satisfy alert < short-ban <= long-ban.'),
                'heuristics.alertThreshold'
            ));
        }

        // 4. VirusTotal API key required when vtEnabled=1.
        if ((string)$this->antivirus->vtEnabled === '1') {
            $vtKey = trim((string)$this->antivirus->vtApiKey);
            if ($vtKey === '' || preg_match('/^[a-fA-F0-9]{32,128}$/D', $vtKey) !== 1) {
                $messages->appendMessage(new Message(
                    gettext('A valid hex VirusTotal API key is required when VirusTotal hash enrichment is enabled.'),
                    'antivirus.vtApiKey'
                ));
            }
        }

        // 5. Protected CIDRs validation (if configured).
        $rawCidrs = trim((string)$this->zones->protectedCidrs);
        if ($rawCidrs !== '') {
            foreach (preg_split('/[\s,]+/', $rawCidrs, -1, PREG_SPLIT_NO_EMPTY) as $token) {
                $parts = explode('/', $token, 2);
                $ip = $parts[0];
                $ipFlags = FILTER_VALIDATE_IP;
                if (filter_var($ip, $ipFlags) === false) {
                    $messages->appendMessage(new Message(
                        sprintf(gettext('Invalid protected CIDR entry: %s'), $token),
                        'zones.protectedCidrs'
                    ));
                    break;
                }
                if (isset($parts[1])) {
                    $isV6 = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
                    $maxPrefix = $isV6 ? 128 : 32;
                    if (!ctype_digit($parts[1]) || (int)$parts[1] < 8 || (int)$parts[1] > $maxPrefix) {
                        $messages->appendMessage(new Message(
                            sprintf(gettext('Invalid prefix length in protected CIDR: %s'), $token),
                            'zones.protectedCidrs'
                        ));
                        break;
                    }
                }
            }
        }

        // 6. Custom YARA rules validation (if non-empty).
        $customYara = (string)$this->antivirus->customYaraRules;
        if (trim($customYara) !== '') {
            $yaraCheck = YaraValidator::validate($customYara);
            if (empty($yaraCheck['ok'])) {
                foreach ($yaraCheck['errors'] as $err) {
                    $messages->appendMessage(new Message((string)$err, 'antivirus.customYaraRules'));
                }
            }
        }

        // 7. Custom feeds: names become feed ids (custom_<name>) and must be unique; at most 32 feeds.
        $feedNames = [];
        $feedCount = 0;
        foreach ($this->custom->feed->iterateItems() as $feed) {
            $feedCount++;
            $feedName = strtolower(trim((string)$feed->name));
            if ($feedName !== '' && isset($feedNames[$feedName])) {
                $messages->appendMessage(new Message(
                    sprintf(gettext('Feed name %s is already used.'), (string)$feed->name),
                    $feed->name->__reference
                ));
            }
            $feedNames[$feedName] = true;
            if ($feedCount > 32) {
                $messages->appendMessage(new Message(
                    gettext('At most 32 custom feeds are supported.'),
                    $feed->name->__reference
                ));
                break;
            }
        }

        // 8. Size limits for the pasted lists, so config.xml stays manageable.
        foreach (['ipBlocklist', 'domainBlocklist', 'sha256Blocklist', 'suricataRules'] as $listField) {
            if (strlen((string)$this->custom->$listField) > 4 * 1024 * 1024) {
                $messages->appendMessage(new Message(
                    gettext('This list is larger than 4 MiB. Host it and add it as a custom feed instead.'),
                    'custom.' . $listField
                ));
            }
        }

        return $messages;
    }
}
