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

use OPNsense\Base\ApiMutableServiceControllerBase;
use OPNsense\Core\Backend;

/**
 * Service lifecycle and preflight-gated reconfigure API controller for Karamazov NGFW.
 */
class ServiceController extends ApiMutableServiceControllerBase
{
    protected static $internalServiceClass = '\OPNsense\Karamazov\Karamazov';
    protected static $internalServiceTemplate = 'OPNsense/Karamazov';
    protected static $internalServiceEnabled = 'general.enabled';
    protected static $internalServiceName = 'karamazov';

    private const ALLOWED_SERVICES = [
        'karamazov_dpid',
        'karamazov_enforcer',
        'karamazov_heuristics',
        'karamazov_avd',
        'karamazov_icapd',
        'karamazov_watchdog',
        'all',
    ];

    /**
     * Validate that a request parameter is a non-boolean scalar and return trimmed string.
     */
    private function requireScalarString($value): ?string
    {
        return (is_scalar($value) && !is_bool($value)) ? trim((string)$value) : null;
    }

    /**
     * Resolve and strictly allowlist the target daemon name.
     */
    private function resolveServiceTarget($service = null): ?string
    {
        if ($service !== null) {
            $candidate = $this->requireScalarString($service);
            if ($candidate === null) {
                return null;
            }
            if ($candidate !== '') {
                return in_array($candidate, self::ALLOWED_SERVICES, true) ? $candidate : null;
            }
        }
        $postVal = $this->request->getPost('service');
        if ($postVal !== null) {
            $candidate = $this->requireScalarString($postVal);
            if ($candidate === null) {
                return null;
            }
            if ($candidate !== '') {
                return in_array($candidate, self::ALLOWED_SERVICES, true) ? $candidate : null;
            }
        }
        $getVal = $this->request->get('service');
        if ($getVal !== null) {
            $candidate = $this->requireScalarString($getVal);
            if ($candidate === null) {
                return null;
            }
            if ($candidate !== '') {
                return in_array($candidate, self::ALLOWED_SERVICES, true) ? $candidate : null;
            }
        }
        return 'all';
    }

    /**
     * Decode a configd JSON payload safely.
     *
     * @return array<string, mixed>|null
     */
    private function decodeBackendJson(?string $raw): ?array
    {
        if ($raw === null || trim($raw) === '') {
            return null;
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : null;
    }

    /**
     * Execute a validated start, stop, or restart action via configdpRun.
     *
     * @return array<string, mixed>
     */
    private function runServiceAction(string $action, $service = null): array
    {
        $target = $this->resolveServiceTarget($service);
        if ($target === null) {
            return [
                'ok' => false,
                'result' => 'failed',
                'status' => 'failed',
                'error' => gettext('Invalid Karamazov service target specified.'),
            ];
        }

        if (method_exists($this, 'sessionClose')) {
            $this->sessionClose();
        }

        $backend = new Backend();
        if ($action === 'start' || $action === 'restart') {
            $backend->configdpRun('template reload', [static::$internalServiceTemplate]);
        }

        $raw = $backend->configdpRun('karamazov ' . $action, [$target]);
        $decoded = $this->decodeBackendJson($raw);
        $ok = is_array($decoded) && !empty($decoded['ok']);

        return [
            'result' => $ok ? 'ok' : 'failed',
            'status' => $ok ? 'ok' : 'failed',
            'service' => $target,
            'response' => $decoded ?? ['raw' => trim((string)$raw)],
        ];
    }

    /**
     * Render templates, run preflight validation, then reconfigure daemons and firewall.
     *
     * Aborts cleanly with validation errors before any daemon restart or pf reload.
     *
     * @return array<string, mixed>
     */
    public function reconfigureAction()
    {
        if (!$this->request->isPost()) {
            return [
                'result' => 'failed',
                'status' => 'failed',
                'error' => gettext('POST request required'),
            ];
        }
        $this->throwReadOnly();

        if (method_exists($this, 'sessionClose')) {
            $this->sessionClose();
        }

        $backend = new Backend();
        $tplOut = trim((string)$backend->configdpRun('template reload', [static::$internalServiceTemplate]));
        if (strtoupper($tplOut) !== 'OK') {
            return [
                'result' => 'failed',
                'status' => 'failed',
                'stage' => 'template_reload',
                'errors' => [sprintf(gettext('Template reload failed: %s'), $tplOut !== '' ? $tplOut : 'empty response')],
                'message' => gettext('Template reload failed before preflight validation.'),
            ];
        }

        $validateRaw = $backend->configdpRun('karamazov validate');
        $validate = $this->decodeBackendJson($validateRaw);
        if ($validate === null || empty($validate['ok'])) {
            $errors = (is_array($validate) && is_array($validate['errors'] ?? null) && !empty($validate['errors']))
                ? array_values(array_map('strval', $validate['errors']))
                : [gettext('Preflight validation failed before service reconfigure.')];
            return [
                'result' => 'failed',
                'status' => 'failed',
                'stage' => 'preflight_validate',
                'errors' => $errors,
                'message' => implode('; ', $errors),
            ];
        }

        $reconfRaw = $backend->configdpRun('karamazov reconfigure');
        $reconf = $this->decodeBackendJson($reconfRaw);
        if ($reconf === null || empty($reconf['ok'])) {
            return [
                'result' => 'failed',
                'status' => 'failed',
                'stage' => 'reconfigure',
                'message' => gettext('Karamazov daemon reconfigure failed.'),
                'reconfigure' => $reconf ?? ['raw' => trim((string)$reconfRaw)],
            ];
        }

        $backend->configdpRun('filter reload');
        // The jobs for feeds and notifications depend on the settings (karamazov_cron).
        $backend->configdpRun('cron restart');

        $warnings = (is_array($reconf['warnings'] ?? null))
            ? array_values(array_map('strval', $reconf['warnings']))
            : [];
        if (!empty($warnings)) {
            return [
                'result' => 'partial',
                'status' => 'partial',
                'stage' => 'completed',
                'warnings' => $warnings,
                'message' => gettext('Applied, but not everything took effect: ') . implode('; ', $warnings),
                'validated' => $validate,
                'reconfigure' => $reconf,
            ];
        }

        return [
            'result' => 'ok',
            'status' => 'ok',
            'stage' => 'completed',
            'validated' => $validate,
            'reconfigure' => $reconf,
        ];
    }

    /**
     * Send a test message to the notification address that was applied last.
     *
     * @return array<string, mixed>
     */
    public function testNotifyAction()
    {
        if (!$this->request->isPost()) {
            return [
                'ok' => false,
                'error' => gettext('POST request required'),
            ];
        }
        $this->throwReadOnly();
        $decoded = $this->decodeBackendJson((new Backend())->configdpRun('karamazov testnotify'));
        return [
            'ok' => !empty($decoded['ok']),
            'error' => is_string($decoded['error'] ?? null) ? $decoded['error'] : '',
        ];
    }

    /**
     * Read-only setup check: each finding has a status (ok, info, warn, fail) and a fix.
     *
     * @return array<string, mixed>
     */
    public function healthAction()
    {
        $backend = new Backend();
        $decoded = $this->decodeBackendJson($backend->configdpRun('karamazov health'));
        if ($decoded === null || !is_array($decoded['checks'] ?? null)) {
            return [
                'ok' => false,
                'checks' => [],
                'error' => gettext('The setup check did not return a result.'),
            ];
        }
        return [
            'ok' => !empty($decoded['ok']),
            'summary' => is_array($decoded['summary'] ?? null) ? $decoded['summary'] : [],
            'checks' => $decoded['checks'],
        ];
    }

    /**
     * Query running status of all Karamazov daemons or a specific allowlisted daemon.
     *
     * @return array<string, mixed>
     */
    public function statusAction($service = null)
    {
        $target = $this->resolveServiceTarget($service);
        if ($target === null) {
            return [
                'status' => 'unknown',
                'ok' => false,
                'error' => gettext('Invalid Karamazov service target specified.'),
            ];
        }

        $backend = new Backend();
        $raw = ($target === 'all')
            ? $backend->configdpRun('karamazov status')
            : $backend->configdpRun('karamazov servicestatus', [$target]);
        $decoded = $this->decodeBackendJson($raw);
        if ($decoded === null || !is_array($decoded['services'] ?? null)) {
            return [
                'status' => 'stopped',
                'ok' => false,
                'services' => [],
            ];
        }

        $anyRunning = false;
        foreach ($decoded['services'] as $svcInfo) {
            if (is_array($svcInfo) && !empty($svcInfo['running'])) {
                $anyRunning = true;
                break;
            }
        }

        return [
            'status' => $anyRunning ? 'running' : 'stopped',
            'ok' => !empty($decoded['ok']),
            'services' => $decoded['services'],
        ];
    }

    /**
     * Start all or one allowlisted Karamazov daemon.
     *
     * @return array<string, mixed>
     */
    public function startAction($service = null)
    {
        if (!$this->request->isPost()) {
            return [
                'result' => 'failed',
                'status' => 'failed',
                'error' => gettext('POST request required'),
            ];
        }
        $this->throwReadOnly();
        return $this->runServiceAction('start', $service);
    }

    /**
     * Stop all or one allowlisted Karamazov daemon.
     *
     * @return array<string, mixed>
     */
    public function stopAction($service = null)
    {
        if (!$this->request->isPost()) {
            return [
                'result' => 'failed',
                'status' => 'failed',
                'error' => gettext('POST request required'),
            ];
        }
        $this->throwReadOnly();
        return $this->runServiceAction('stop', $service);
    }

    /**
     * Restart all or one allowlisted Karamazov daemon.
     *
     * @return array<string, mixed>
     */
    public function restartAction($service = null)
    {
        if (!$this->request->isPost()) {
            return [
                'result' => 'failed',
                'status' => 'failed',
                'error' => gettext('POST request required'),
            ];
        }
        $this->throwReadOnly();
        return $this->runServiceAction('restart', $service);
    }
}
