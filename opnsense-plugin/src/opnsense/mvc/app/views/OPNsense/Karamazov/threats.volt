{#
 # Copyright (C) 2026 Karamazov NGFW Contributors
 # All rights reserved.
 #}

{{ partial("OPNsense/Karamazov/karamazov_styles") }}

<div class="karamazov-page" data-karamazov-page="threats">
    <div id="karamazov-status-banner" class="alert alert-info hidden" role="status"></div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="karamazov-head">
                <div>
                    <h2>{{ lang._('Threat monitor') }}</h2>
                    <p class="text-muted">{{ lang._('Every finding from Suricata, DPI, behaviour checks and file scanning, newest first. New findings appear live; use the filters to search older ones.') }}</p>
                </div>
                <div class="karamazov-head-tools">
                    <span id="karamazov-sse-badge" class="label label-default">{{ lang._('Connecting') }}</span>
                    <button type="button" class="btn btn-default btn-sm" id="btn-sse-toggle">
                        <span class="fa fa-pause"></span> {{ lang._('Pause live updates') }}
                    </button>
                </div>
            </div>

            <form id="frm-threat-filters">
                <div class="karamazov-fields">
                    <div class="karamazov-field">
                        <label for="filter-zone">{{ lang._('Zone') }}</label>
                        <select id="filter-zone" class="form-control">
                            <option value="">{{ lang._('All zones') }}</option>
                            <option value="UNZONED">UNZONED</option>
                        </select>
                    </div>
                    <div class="karamazov-field">
                        <label for="filter-detector">{{ lang._('Check') }}</label>
                        <select id="filter-detector" class="form-control">
                            <option value="">{{ lang._('All checks') }}</option>
                        </select>
                    </div>
                    <div class="karamazov-field">
                        <label for="filter-search">{{ lang._('Search') }}</label>
                        <input type="text" id="filter-search" class="form-control" maxlength="128" placeholder="{{ lang._('IP, host name or text') }}">
                    </div>
                    <div class="karamazov-field">
                        <label for="filter-limit">{{ lang._('Rows per page') }}</label>
                        <select id="filter-limit" class="form-control">
                            <option value="50">50</option>
                            <option value="100" selected="selected">100</option>
                            <option value="200">200</option>
                        </select>
                    </div>
                </div>
                <div class="karamazov-actions-row">
                    <button type="button" class="btn btn-primary btn-sm" id="btn-threat-search">
                        <span class="fa fa-search"></span> {{ lang._('Search') }}
                    </button>
                    <button type="button" class="btn btn-default btn-sm" id="btn-threat-prev">{{ lang._('Previous') }}</button>
                    <button type="button" class="btn btn-default btn-sm" id="btn-threat-next">{{ lang._('Next') }}</button>
                    <span id="threat-page-info" class="text-muted small" role="status" aria-live="polite" aria-atomic="true"></span>
                    {# Not a live region: it changes with every streamed finding and must not be announced each time. #}
                    <span id="threat-new-note" class="text-muted small hidden"></span>
                </div>
            </form>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="table-responsive">
                <table class="table table-condensed table-hover" id="karamazov-threats-table">
                    <thead>
                        <tr>
                            <th>{{ lang._('ID') }}</th>
                            <th>{{ lang._('Time (UTC)') }}</th>
                            <th>{{ lang._('Zone') }}</th>
                            <th>{{ lang._('Check') }}</th>
                            <th>{{ lang._('ATT&CK') }}</th>
                            <th>{{ lang._('Score') }}</th>
                            <th>{{ lang._('Source') }}</th>
                            <th>{{ lang._('Destination') }}</th>
                            <th>{{ lang._('Host') }}</th>
                            <th>{{ lang._('Summary') }}</th>
                            <th>{{ lang._('Action taken') }}</th>
                            <th></th>
                        </tr>
                    </thead>
                    <tbody id="karamazov-threats-tbody">
                        <tr class="karamazov-empty-row"><td colspan="12" class="text-muted">{{ lang._('No findings match. Clear the filters or wait for new detections.') }}</td></tr>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="karamazov-head">
                <div>
                    <h3>{{ lang._('Silenced') }}</h3>
                    <p class="text-muted">{{ lang._('What your false alarm marks keep quiet, until when, and up to which size. Everything here still counts as evidence for blocking, except a mark on a threat list, virus or Suricata finding.') }}</p>
                </div>
            </div>
            <div class="table-responsive">
                <table class="table table-condensed" id="karamazov-silenced-table">
                    <thead>
                        <tr>
                            <th>{{ lang._('What is quiet') }}</th>
                            <th>{{ lang._('Until (UTC)') }}</th>
                            <th>{{ lang._('Largest size covered') }}</th>
                            <th>{{ lang._('Times hidden on other devices') }}</th>
                            <th></th>
                        </tr>
                    </thead>
                    <tbody id="karamazov-silenced-tbody">
                        <tr><td colspan="5" class="text-muted">{{ lang._('Nothing is silenced.') }}</td></tr>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="karamazov-head">
                <div>
                    <h3>{{ lang._('Block or unblock an address') }}</h3>
                    <p class="text-muted">{{ lang._('Adds the address to the karamazov_ban firewall table for the chosen time. Your protected networks (management, gateways, your hypervisor host) are refused automatically, so you cannot lock yourself out.') }}</p>
                </div>
            </div>
            <form id="frm-manual-ban">
                <div class="karamazov-fields">
                    <div class="karamazov-field">
                        <label for="ban-ip">{{ lang._('IP address or CIDR') }}</label>
                        <input type="text" id="ban-ip" class="form-control" maxlength="49" placeholder="203.0.113.10">
                    </div>
                    <div class="karamazov-field">
                        <label for="ban-ttl">{{ lang._('Block for') }}</label>
                        <select id="ban-ttl" class="form-control">
                            <option value="900">{{ lang._('15 minutes') }}</option>
                            <option value="3600">{{ lang._('1 hour') }}</option>
                            <option value="21600">{{ lang._('6 hours') }}</option>
                            <option value="86400">{{ lang._('24 hours') }}</option>
                            <option value="604800">{{ lang._('7 days') }}</option>
                        </select>
                    </div>
                    <div class="karamazov-field">
                        <label for="ban-reason">{{ lang._('Reason (shown in logs)') }}</label>
                        <input type="text" id="ban-reason" class="form-control" maxlength="128" value="manual_ui">
                    </div>
                </div>
                <div class="karamazov-actions-row">
                    <button type="button" class="btn btn-danger btn-sm" id="btn-manual-ban">
                        <span class="fa fa-ban"></span> {{ lang._('Block') }}
                    </button>
                    <button type="button" class="btn btn-default btn-sm" id="btn-manual-unban">
                        <span class="fa fa-unlock"></span> {{ lang._('Unblock') }}
                    </button>
                </div>
            </form>
        </div>
    </div>
</div>

<script src="{{ cache_safe('/ui/js/karamazov/karamazov-ui.js') }}"></script>
