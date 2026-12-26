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

use OPNsense\Core\Config;

/**
 * Return the OPNsense\Karamazov configuration SimpleXMLElement or null.
 */
function karamazov_get_config_node()
{
    $cfg = Config::getInstance()->object();
    if (isset($cfg->OPNsense->Karamazov)) {
        return $cfg->OPNsense->Karamazov;
    }
    return null;
}

/**
 * Check whether Karamazov NGFW is globally enabled.
 */
function karamazov_enabled()
{
    $node = karamazov_get_config_node();
    return $node !== null && isset($node->general->enabled) && (string)$node->general->enabled === '1';
}

/**
 * Check whether a Karamazov module switch is on (missing means on, as in the model defaults).
 */
function karamazov_module_enabled($field)
{
    // A component left out of this package (build_pkg.sh --without) counts as off.
    static $built = null;
    if ($built === null) {
        $info = @json_decode((string)@file_get_contents('/usr/local/share/karamazov/build.json'), true);
        $built = (is_array($info) && isset($info['components']) && is_array($info['components']))
            ? $info['components'] : ['dpi', 'heuristics', 'av'];
    }
    $component = ['dpiEnabled' => 'dpi', 'heuristicsEnabled' => 'heuristics', 'antivirusEnabled' => 'av'][$field] ?? null;
    if ($component !== null && !in_array($component, $built, true)) {
        return false;
    }
    $node = karamazov_get_config_node();
    if ($node === null || !isset($node->general->$field)) {
        return true;
    }
    return (string)$node->general->$field === '1';
}

/**
 * Check whether web proxy (ICAP) scanning is enabled for the zones that opted in.
 */
function karamazov_icap_enabled()
{
    if (!karamazov_enabled() || !karamazov_module_enabled('antivirusEnabled')) {
        return false;
    }
    $node = karamazov_get_config_node();
    return $node !== null &&
        isset($node->inspection->enableIcap) &&
        (string)$node->inspection->enableIcap === '1';
}

/**
 * Return service definitions for OPNsense service management.
 */
function karamazov_services()
{
    $services = [];
    if (!karamazov_enabled()) {
        return $services;
    }

    $daemons = [];
    if (karamazov_module_enabled('dpiEnabled')) {
        $daemons['karamazov_dpid'] = 'Karamazov Active DPI Daemon';
    }
    $daemons['karamazov_enforcer'] = 'Karamazov Privilege-Separated Enforcer';
    if (karamazov_module_enabled('heuristicsEnabled')) {
        $daemons['karamazov_heuristics'] = 'Karamazov Behavioral Heuristic Engine';
    }
    if (karamazov_module_enabled('antivirusEnabled')) {
        $daemons['karamazov_avd'] = 'Karamazov 4-Stage Active AV Engine';
    }
    $daemons['karamazov_watchdog'] = 'Karamazov Health and Rollback Watchdog';

    foreach ($daemons as $name => $desc) {
        $services[] = [
            'description' => gettext($desc),
            'configd' => [
                'restart' => ['karamazov restart ' . $name],
                'start' => ['karamazov start ' . $name],
                'stop' => ['karamazov stop ' . $name],
            ],
            'pidfile' => '/var/run/karamazov/' . $name . '.pid',
            'name' => $name,
        ];
    }

    if (karamazov_icap_enabled()) {
        $services[] = [
            'description' => gettext('Karamazov Inline ICAP Pre-Delivery Scanner'),
            'configd' => [
                'restart' => ['karamazov restart karamazov_icapd'],
                'start' => ['karamazov start karamazov_icapd'],
                'stop' => ['karamazov stop karamazov_icapd'],
            ],
            'pidfile' => '/var/run/karamazov/karamazov_icapd.pid',
            'name' => 'karamazov_icapd',
        ];
    }

    return $services;
}

/**
 * Register OPNsense configuration lifecycle hooks.
 */
function karamazov_configure()
{
    return [
        'bootup' => ['karamazov_configure_do'],
        'local' => ['karamazov_configure_do'],
        'newwanip' => ['karamazov_configure_do:2'],
    ];
}

/**
 * Ensure pf persist table backing files exist and load the karamazov anchor ruleset.
 */
function karamazov_load_pf_anchor()
{
    // pfctl refuses the whole anchor when a "persist file" table source is missing.
    $tableFiles = ['/var/db/karamazov/feeds/karamazov-blocklist.txt', '/var/db/karamazov/custom/blocklist.txt'];
    if (defined('KARAMAZOV_DB_DIR')) {  // test harness only
        $tableFiles = str_replace('/var/db/karamazov', KARAMAZOV_DB_DIR, $tableFiles);
    }
    foreach ($tableFiles as $tableFile) {
        if (!is_dir(dirname($tableFile))) {
            @mkdir(dirname($tableFile), 0750, true);
        }
        if (!file_exists($tableFile)) {
            @touch($tableFile);
        }
    }
    if (file_exists('/usr/local/etc/karamazov/pf-karamazov.conf') && function_exists('mwexec')) {
        mwexec('/sbin/pfctl -a karamazov -f /usr/local/etc/karamazov/pf-karamazov.conf', true);
    }
}

/**
 * Materialize Karamazov directories, templates, and service configuration.
 */
function karamazov_configure_do($verbose = false)
{
    if ($verbose) {
        echo 'Configuring Karamazov NGFW...';
        flush();
    }

    if (!karamazov_enabled()) {
        if ($verbose) {
            echo "disabled.\n";
        }
        return;
    }

    foreach (['/var/run/karamazov', '/var/db/karamazov', '/var/db/karamazov/feeds', '/var/db/karamazov/custom', '/var/db/karamazov/quarantine', '/var/spool/karamazov/filestore'] as $dir) {
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
    }

    configdp_run('template reload OPNsense/Karamazov');
    karamazov_load_pf_anchor();
    configd_run('karamazov reconfigure');

    if ($verbose) {
        echo "done.\n";
    }
}

/**
 * pf anchor placement for Karamazov: "head" (default, decides before all filter rules) or "tail".
 */
function karamazov_rule_placement($karamazovNode)
{
    $priority = ($karamazovNode !== null && isset($karamazovNode->general->rulePriority))
        ? trim((string)$karamazovNode->general->rulePriority) : 'first';
    return $priority === 'last' ? 'tail' : 'head';
}

/**
 * Interfaces of the enabled zones in Enforce, none while the global mode is Monitor.
 *
 * @return array<int, string>
 */
function karamazov_enforced_interfaces($karamazovNode)
{
    $cfg = Config::getInstance()->object();
    $interfaces = [];
    if ($karamazovNode === null || !isset($karamazovNode->zones) || (string)($karamazovNode->general->mode ?? '') !== 'enforce') {
        return $interfaces;
    }

    if (!isset($karamazovNode->zones->zone)) {
        return $interfaces;
    }
    foreach ($karamazovNode->zones->zone as $zone) {
        $enabled = isset($zone->enabled) ? (string)$zone->enabled : '1';
        $mode = isset($zone->mode) ? trim((string)$zone->mode) : 'monitor';
        if ($enabled !== '1' || $mode !== 'enforce') {
            continue;
        }
        $ifList = isset($zone->interfaces) ? (string)$zone->interfaces : '';
        foreach (array_filter(array_map('trim', explode(',', $ifList))) as $ifName) {
            if (isset($cfg->interfaces->$ifName)) {
                $interfaces[$ifName] = $ifName;
            }
        }
    }

    return array_values($interfaces);
}

/**
 * Register Karamazov pf tables, and QUIC force-TCP blocks.
 *
 * Never overwrites native OPNsense or Suricata user filter rules.
 */
function karamazov_firewall($fw)
{
    if (!karamazov_enabled()) {
        return;
    }

    $node = karamazov_get_config_node();
    // Only interfaces of zones in Enforce are touched: Monitor blocks nothing by itself.
    $enforcedIfs = karamazov_enforced_interfaces($node);

    // 1. Register the Karamazov pf anchor. "head" puts it before every OPNsense filter rule on every
    // interface, so a ban or blocklist entry cannot be bypassed by an earlier "pass quick" rule; "quick"
    // stops evaluation when one of its block rules matches. Protected networks stay exempt inside the
    // anchor (they are never banned and never dropped), which is what keeps the GUI reachable.
    // Tables <karamazov_allowlist>, <karamazov_ban>, <karamazov_feed_ban> and <karamazov_custom_ban>
    // live only in /usr/local/etc/karamazov/pf-karamazov.conf; rules.debug never references them.
    $placement = karamazov_rule_placement($node);
    $fw->registerAnchor('karamazov', 'fw', 0, $placement, $placement === 'head');
    karamazov_load_pf_anchor();

    // 2. Force-TCP Web visibility: block outbound QUIC (UDP/443 ONLY via to_port) when blockQuic=1.
    $blockQuic = $node !== null && isset($node->inspection->blockQuic) && (string)$node->inspection->blockQuic === '1';
    if ($blockQuic) {
        $cfgObj = Config::getInstance()->object();
        foreach ($enforcedIfs as $ifName) {
            // Internet-facing interfaces (the wan slot, or any with an upstream gateway) are skipped:
            // blocking inbound QUIC there does nothing for inspection.
            $ifCfg = $cfgObj->interfaces->$ifName ?? null;
            if ($ifName === 'wan' || ($ifCfg !== null && trim((string)($ifCfg->gateway ?? '')) !== '')) {
                continue;
            }
            $fw->registerFilterRule(
                10,
                [
                    'interface' => $ifName,
                    'direction' => 'in',
                    'quick' => true,
                    'type' => 'block',
                    'protocol' => 'udp',
                    'to_port' => '443',
                    'descr' => 'Karamazov Force-TCP: block QUIC UDP/443 for TLS inspection',
                    '#ref' => 'OPNsense/Karamazov/block_quic',
                ]
            );
        }
    }
}

/**
 * Register Karamazov syslog facilities for syslog-ng routing.
 */
function karamazov_syslog()
{
    $logFacilities = [];
    $logFacilities['karamazov'] = [
        'facility' => [
            'karamazov',
            'karamazov_dpid',
            'karamazov_enforcer',
            'karamazov_heuristics',
            'karamazov_avd',
            'karamazov_icapd',
            'karamazov_watchdog',
        ],
    ];
    return $logFacilities;
}

/**
 * Register the periodic jobs that the user switched on: feed updates, notifications and sharing of training data.
 */
function karamazov_cron()
{
    $jobs = [];
    if (!karamazov_enabled()) {
        return $jobs;
    }
    $node = karamazov_get_config_node();
    $autoUpdate = $node !== null && isset($node->feeds->autoUpdate) && (string)$node->feeds->autoUpdate === '1';
    if ($autoUpdate) {
        $jobs[]['autocron'] = [
            '/usr/local/sbin/configctl karamazov updatefeeds',
            '17',
            '*/4',
            '*',
            '*',
            '*',
        ];
    }
    if ($node !== null && isset($node->general->mlShareTraining) && (string)$node->general->mlShareTraining === '1') {
        // Sends at most one report a day, at a time of its own choice.
        $jobs[]['autocron'] = ['/usr/local/sbin/configctl karamazov training send', '23', '*', '*', '*', '*'];
    }
    if ($node !== null && isset($node->notify->url) && trim((string)$node->notify->url) !== '') {
        $jobs[]['autocron'] = [
            '/usr/local/sbin/configctl karamazov notify',
            '*/5',
            '*',
            '*',
            '*',
            '*',
        ];
    }
    return $jobs;
}
