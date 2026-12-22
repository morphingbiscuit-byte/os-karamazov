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

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

/**
 * Threat telemetry query, SSE streaming, manual ban, and quarantine metadata API.
 */
class ThreatsController extends ApiControllerBase
{
    // Zone names are user-defined: same rule as the model (stored upper case) plus UNZONED.
    private const ZONE_FILTER_RE = '/^([A-Z][A-Z0-9_]{0,15})?$/D';

    /**
     * Validate that a request parameter is a non-boolean scalar and return trimmed string.
     */
    private function requireScalarString($value): ?string
    {
        return (is_scalar($value) && !is_bool($value)) ? trim((string)$value) : null;
    }

    /**
     * Validate a bounded integer parameter.
     */
    private function validateBoundedInt($raw, int $default, int $min, int $max): ?int
    {
        if ($raw === null) {
            return $default;
        }
        $str = $this->requireScalarString($raw);
        if ($str === null) {
            return null;
        }
        if ($str === '') {
            return $default;
        }
        $val = filter_var(
            $str,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => $min, 'max_range' => $max]]
        );
        return ($val === false) ? null : (int)$val;
    }

    /**
     * Validate an IPv4/IPv6 address or CIDR with prefix bounds matching karamazov-enforcer.
     */
    private function validateIpOrCidr(string $raw): ?string
    {
        $candidate = trim($raw);
        if ($candidate === '' || strlen($candidate) > 49) {
            return null;
        }
        $parts = explode('/', $candidate, 2);
        $ip = $parts[0];
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return null;
        }
        if (count($parts) === 2) {
            $isV6 = filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false;
            $minPrefix = $isV6 ? 64 : 24;
            $maxPrefix = $isV6 ? 128 : 32;
            $prefix = filter_var(
                $parts[1],
                FILTER_VALIDATE_INT,
                ['options' => ['min_range' => $minPrefix, 'max_range' => $maxPrefix]]
            );
            if ($prefix === false) {
                return null;
            }
            return $ip . '/' . (int)$prefix;
        }
        return $ip;
    }

    /**
     * Validate strict 64-character SHA-256 hex digest.
     */
    private function validateSha256(string $raw): ?string
    {
        $candidate = trim($raw);
        if (preg_match('/^[a-fA-F0-9]{64}$/D', $candidate) !== 1) {
            return null;
        }
        return strtolower($candidate);
    }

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
     * Query paginated and filtered findings from the SQLite WAL telemetry database.
     *
     * @return array<string, mixed>
     */
    public function queryAction()
    {
        $limit = $this->validateBoundedInt($this->request->get('limit'), 100, 1, 1000);
        $offset = $this->validateBoundedInt($this->request->get('offset'), 0, 0, 100000);
        if ($limit === null || $offset === null) {
            return ['ok' => false, 'error' => gettext('Invalid limit or offset parameter.')];
        }

        $rawZone = $this->request->get('zone');
        $zoneStr = ($rawZone === null) ? '' : $this->requireScalarString($rawZone);
        if ($zoneStr === null) {
            return ['ok' => false, 'error' => gettext('Invalid VLAN zone filter.')];
        }
        $zone = strtoupper($zoneStr);
        if (preg_match(self::ZONE_FILTER_RE, $zone) !== 1) {
            return ['ok' => false, 'error' => gettext('Invalid VLAN zone filter.')];
        }

        $rawDetector = $this->request->get('detector');
        $detector = ($rawDetector === null) ? '' : $this->requireScalarString($rawDetector);
        if ($detector === null || preg_match('/^(?!-)[a-zA-Z0-9_.-]{0,64}$/D', $detector) !== 1) {
            return ['ok' => false, 'error' => gettext('Invalid detector filter.')];
        }

        $rawSearch = $this->request->get('search');
        $search = ($rawSearch === null) ? '' : $this->requireScalarString($rawSearch);
        if ($search === null || preg_match('/^(?!-)[a-zA-Z0-9._:\/ -]{0,128}$/D', $search) !== 1) {
            return ['ok' => false, 'error' => gettext('Invalid search query characters.')];
        }

        $backend = new Backend();
        $raw = $backend->configdpRun(
            'karamazov threats query',
            [(string)$limit, (string)$offset, $zone, $detector, $search]
        );
        return $this->decodeJsonOrError($raw, gettext('Failed to query threat telemetry.'));
    }

    /**
     * Return aggregate threat severity, zone, detector, and feed counters.
     *
     * @return array<string, mixed>
     */
    public function summaryAction()
    {
        $backend = new Backend();
        $raw = $backend->configdpRun('karamazov threats summary');
        return $this->decodeJsonOrError($raw, gettext('Failed to load threat summary.'));
    }

    /**
     * Manually ban an IPv4/IPv6 address or CIDR via karamazov-enforcer.
     *
     * @return array<string, mixed>
     */
    public function banAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('POST request required')];
        }
        $this->throwReadOnly();

        $ipStr = $this->requireScalarString($this->request->getPost('ip'));
        $ip = ($ipStr !== null) ? $this->validateIpOrCidr($ipStr) : null;
        if ($ip === null) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('Valid IP or bounded CIDR required.')];
        }

        $ttl = $this->validateBoundedInt($this->request->getPost('ttl'), 900, 60, 2592000);
        if ($ttl === null) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('TTL must be between 60 and 2592000 seconds.')];
        }

        $rawReason = $this->request->getPost('reason');
        if ($rawReason === null) {
            $reason = 'manual_ui';
        } else {
            $reason = $this->requireScalarString($rawReason);
            if ($reason === null) {
                return ['ok' => false, 'result' => 'failed', 'error' => gettext('Invalid ban reason format.')];
            }
            if ($reason === '') {
                $reason = 'manual_ui';
            }
        }
        if (preg_match('/^(?!-)[a-zA-Z0-9._:\/ -]{1,128}$/D', $reason) !== 1) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('Invalid ban reason format.')];
        }

        $backend = new Backend();
        $raw = $backend->configdpRun('karamazov threats ban', [$ip, (string)$ttl, $reason]);
        return $this->decodeJsonOrError($raw, gettext('Failed to execute ban action.'));
    }

    /**
     * Remove an IPv4/IPv6 address or CIDR from the active ban table.
     *
     * @return array<string, mixed>
     */
    public function unbanAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('POST request required')];
        }
        $this->throwReadOnly();

        $ipStr = $this->requireScalarString($this->request->getPost('ip'));
        $ip = ($ipStr !== null) ? $this->validateIpOrCidr($ipStr) : null;
        if ($ip === null) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('Valid IP or bounded CIDR required.')];
        }

        $backend = new Backend();
        $raw = $backend->configdpRun('karamazov threats unban', [$ip]);
        return $this->decodeJsonOrError($raw, gettext('Failed to execute unban action.'));
    }

    /**
     * Mark (or clear) one finding as a false alarm. Marks on machine-learning findings feed the
     * automatic model rollback, which is checked straight away.
     *
     * @return array<string, mixed>
     */
    public function falseAlarmAction()
    {
        return $this->markFinding(false);
    }

    /**
     * Confirm one finding as a real attack (or take that back), so that similar behaviour is told earlier.
     *
     * @return array<string, mixed>
     */
    public function confirmAction()
    {
        return $this->markFinding(true);
    }

    /**
     * @param bool $confirm confirm it as an attack, or mark it as a false alarm
     * @return array<string, mixed>
     */
    private function markFinding(bool $confirm)
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('POST request required')];
        }
        $this->throwReadOnly();

        $idStr = $this->requireScalarString($this->request->getPost('id'));
        if ($idStr === null || !preg_match('/^[1-9][0-9]{0,17}$/D', $idStr)) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('A valid finding id is required.')];
        }
        $setStr = $this->requireScalarString($this->request->getPost('value'));
        $set = ($setStr === '0') ? 'no' : 'yes';

        $backend = new Backend();
        $raw = $confirm
            ? $backend->configdpRun('karamazov threats confirm', [$idStr, $set])
            : $backend->configdpRun('karamazov threats falsealarm', [$idStr, $set]);
        return $this->decodeJsonOrError($raw, gettext('Failed to update the finding.'));
    }

    /**
     * What false-alarm marks keep quiet right now, and until when.
     *
     * @return array<string, mixed>
     */
    public function silencedAction()
    {
        $backend = new Backend();
        $raw = $backend->configdpRun('karamazov threats silenced');
        return $this->decodeJsonOrError($raw, gettext('Failed to list what is silenced.'));
    }

    /**
     * Take back one entry of that list.
     *
     * @return array<string, mixed>
     */
    public function unsilenceAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('POST request required')];
        }
        $this->throwReadOnly();

        $idStr = $this->requireScalarString($this->request->getPost('id'));
        if ($idStr === null || !preg_match('/^[0-9a-f]{16}$/D', $idStr)) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('A valid id is required.')];
        }

        $backend = new Backend();
        $raw = $backend->configdpRun('karamazov threats unsilence', [$idStr]);
        return $this->decodeJsonOrError($raw, gettext('Failed to take back the silence.'));
    }

    /**
     * List sanitized metadata for quarantined payloads (raw payload downloads are never exposed).
     *
     * @return array<string, mixed>
     */
    public function quarantineListAction()
    {
        $backend = new Backend();
        $raw = $backend->configdpRun('karamazov quarantine list');
        return $this->decodeJsonOrError($raw, gettext('Failed to list quarantine vault.'));
    }

    /**
     * Delete one quarantined entry identified strictly by SHA-256 hex digest.
     *
     * @return array<string, mixed>
     */
    public function quarantineDeleteAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('POST request required')];
        }
        $this->throwReadOnly();

        $shaStr = $this->requireScalarString($this->request->getPost('sha256'));
        $sha256 = ($shaStr !== null) ? $this->validateSha256($shaStr) : null;
        if ($sha256 === null) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('Valid 64-character SHA-256 hex digest required.')];
        }

        $backend = new Backend();
        $raw = $backend->configdpRun('karamazov quarantine delete', [$sha256]);
        return $this->decodeJsonOrError($raw, gettext('Failed to delete quarantine entry.'));
    }

    /**
     * Purge all quarantined payloads from the vault.
     *
     * @return array<string, mixed>
     */
    public function quarantinePurgeAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'result' => 'failed', 'error' => gettext('POST request required')];
        }
        $this->throwReadOnly();

        $backend = new Backend();
        $raw = $backend->configdpRun('karamazov quarantine purge');
        return $this->decodeJsonOrError($raw, gettext('Failed to purge quarantine vault.'));
    }

    /**
     * Stream live threat findings over Server-Sent Events (SSE) using configdStream.
     */
    public function streamAction()
    {
        $rawSince = $this->request->get('since_id');
        if ($rawSince === null) {
            $rawSince = $this->request->getHeader('Last-Event-ID');
        }
        if ($rawSince !== null && $this->requireScalarString($rawSince) === null) {
            return ['ok' => false, 'error' => gettext('Invalid since_id parameter.')];
        }
        $sinceId = $this->validateBoundedInt($rawSince, 0, 0, PHP_INT_MAX);
        if ($sinceId === null) {
            $sinceId = 0;
        }

        return $this->configdStream(
            'karamazov stream threats',
            [(string)$sinceId],
            [
                'Content-Type: text/event-stream',
                'Cache-Control: no-cache',
            ],
            60
        );
    }
}
