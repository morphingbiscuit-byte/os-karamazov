{#
 # Copyright (C) 2026 Karamazov NGFW Contributors
 # All rights reserved.
 #}

{{ partial("OPNsense/Karamazov/karamazov_styles") }}

<div class="karamazov-page" data-karamazov-page="dashboard">
    <div id="karamazov-status-banner" class="alert alert-info hidden" role="status"></div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="karamazov-head">
                <div>
                    <h2>{{ lang._('Status') }}</h2>
                    <p class="text-muted">
                        {{ lang._('Suricata blocks known threats inline. Karamazov adds application detection (DPI), behaviour checks and file scanning alongside it.') }}
                    </p>
                </div>
                <div class="karamazov-head-tools">
                    <span class="text-muted small" id="karamazov-last-updated">{{ lang._('Loading...') }}</span>
                    <button type="button" class="btn btn-default btn-sm" id="btn-dashboard-pause" aria-pressed="false">{{ lang._('Pause updates') }}</button>
                    <div class="btn-group" role="group" aria-label="{{ lang._('Service Controls') }}">
                        <button type="button" class="btn btn-default btn-sm" id="btn-svc-start" data-karamazov-svc-action="start">
                            <span class="fa fa-play text-success"></span> {{ lang._('Start All') }}
                        </button>
                        <button type="button" class="btn btn-default btn-sm" id="btn-svc-restart" data-karamazov-svc-action="restart">
                            <span class="fa fa-refresh"></span> {{ lang._('Restart All') }}
                        </button>
                        <button type="button" class="btn btn-default btn-sm" id="btn-svc-stop" data-karamazov-svc-action="stop">
                            <span class="fa fa-stop text-danger"></span> {{ lang._('Stop All') }}
                        </button>
                        <button type="button" class="btn btn-primary btn-sm" id="btn-svc-reconfigure" data-karamazov-svc-action="reconfigure">
                            <span class="fa fa-check"></span> {{ lang._('Save and apply') }}
                        </button>
                    </div>
                </div>
            </div>

            <div class="karamazov-stats" id="karamazov-summary-cards">
                <div class="karamazov-stat">
                    <div class="karamazov-stat-label">{{ lang._('Total findings') }}</div>
                    <div class="karamazov-stat-value" id="stat-total-findings">...</div>
                </div>
                <div class="karamazov-stat">
                    <div class="karamazov-stat-label">{{ lang._('High severity (score 70+)') }}</div>
                    <div class="karamazov-stat-value" id="stat-high-severity">...</div>
                </div>
                <div class="karamazov-stat">
                    <div class="karamazov-stat-label">{{ lang._('Blocked actions') }}</div>
                    <div class="karamazov-stat-value" id="stat-blocked-actions">...</div>
                    <div class="karamazov-stat-label hidden" id="stat-would-block"></div>
                </div>
                <div class="karamazov-stat">
                    <div class="karamazov-stat-label">{{ lang._('Active feeds') }}</div>
                    <div class="karamazov-stat-value" id="stat-active-feeds">...</div>
                </div>
            </div>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="karamazov-head">
                <div>
                    <h3>{{ lang._('Setup check') }}</h3>
                    <p class="text-muted">{{ lang._('What is working, what is not, and how to fix it. Read-only; it changes nothing.') }}</p>
                </div>
                <div class="karamazov-head-tools">
                    <span class="text-muted small" id="karamazov-health-summary"></span>
                    <button type="button" class="btn btn-default btn-sm" id="btn-health-refresh">
                        <span class="fa fa-stethoscope"></span> {{ lang._('Check again') }}
                    </button>
                </div>
            </div>
            <ul class="karamazov-health" id="karamazov-health-list" aria-live="polite">
                <li class="text-muted">{{ lang._('Checking...') }}</li>
            </ul>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="karamazov-head">
                <h3>{{ lang._('Daemons') }}</h3>
            </div>
            <div class="table-responsive">
                <table class="table table-condensed">
                    <thead>
                        <tr>
                            <th>{{ lang._('Daemon') }}</th>
                            <th>{{ lang._('Role') }}</th>
                            <th>{{ lang._('State') }}</th>
                            <th>{{ lang._('PID') }}</th>
                            <th class="text-right">{{ lang._('Actions') }}</th>
                        </tr>
                    </thead>
                    <tbody id="karamazov-service-cards">
                        <tr><td colspan="5" class="text-muted">{{ lang._('Loading...') }}</td></tr>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="karamazov-head">
                <div>
                    <h3>{{ lang._('Zones') }}</h3>
                    <p class="text-muted">
                        {{ lang._('Enforce blocks threats; monitor only logs them. Keep a new zone on monitor for 2 to 3 days, then switch it to enforce once the alerts look right.') }}
                    </p>
                </div>
                <div class="karamazov-head-tools">
                    <a href="/ui/karamazov/index/inspection" class="btn btn-primary btn-sm">
                        <span class="fa fa-pencil"></span> {{ lang._('Edit zones') }}
                    </a>
                </div>
            </div>
            <div class="table-responsive">
                <table class="table table-condensed">
                    <thead>
                        <tr>
                            <th>{{ lang._('Zone') }}</th>
                            <th>{{ lang._('Mode') }}</th>
                            <th>{{ lang._('Interfaces') }}</th>
                        </tr>
                    </thead>
                    <tbody id="karamazov-zone-cards">
                        <tr><td colspan="3" class="text-muted">{{ lang._('Loading...') }}</td></tr>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="karamazov-head">
                <h3>{{ lang._('Latest findings') }}</h3>
                <div class="karamazov-head-tools">
                    <span id="karamazov-sse-badge" class="label label-default">{{ lang._('Connecting') }}</span>
                    <a href="/ui/karamazov/index/threats" class="btn btn-default btn-sm">{{ lang._('Open threat monitor') }}</a>
                </div>
            </div>
            <div class="table-responsive">
                <table class="table table-condensed table-hover">
                    <thead>
                        <tr>
                            <th>{{ lang._('ID') }}</th>
                            <th>{{ lang._('Zone') }}</th>
                            <th>{{ lang._('Check') }}</th>
                            <th>{{ lang._('Score') }}</th>
                            <th>{{ lang._('Source') }}</th>
                            <th>{{ lang._('Destination') }}</th>
                            <th>{{ lang._('Summary') }}</th>
                            <th>{{ lang._('Action') }}</th>
                        </tr>
                    </thead>
                    <tbody id="karamazov-dashboard-stream-body">
                        <tr class="karamazov-empty-row"><td colspan="8" class="text-muted">{{ lang._('No findings yet. New detections appear here as they happen.') }}</td></tr>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="karamazov-settings-head">
            <h3>{{ lang._('Settings') }}</h3>
            <p class="text-muted">{{ lang._('Save and apply stores the settings, checks them and puts them into use. Save only stores them for later.') }}</p>
        </div>
        {{ partial("layout_partials/base_form", ['fields': generalForm, 'id': 'frm_general']) }}
        <div class="content-box-main karamazov-form-actions">
            <button class="btn btn-primary" id="btn-apply-general" type="button">
                <span class="fa fa-check"></span> {{ lang._('Save and apply') }}
            </button>
            <button class="btn btn-default" id="btn-save-general" type="button">
                <span class="fa fa-save"></span> {{ lang._('Save only') }}
            </button>
            <button class="btn btn-default" id="btn-test-notify" type="button" title="{{ lang._('Uses the settings that were applied last.') }}">
                <span class="fa fa-paper-plane"></span> {{ lang._('Send a test notification') }}
            </button>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="karamazov-head">
                <div>
                    <h3>{{ lang._('Shared training data') }}</h3>
                    <p class="text-muted" id="karamazov-training-note">{{ lang._('Only if you switched it on in the settings above. Look at the next report before it is sent, or take everything back.') }}</p>
                </div>
                <div class="karamazov-head-tools">
                    <button type="button" class="btn btn-default btn-sm" id="btn-training-preview">{{ lang._('Show what is sent') }}</button>
                    <button type="button" class="btn btn-default btn-sm" id="btn-training-delete">{{ lang._('Delete my data') }}</button>
                </div>
            </div>
            <div class="form-inline">
                <label for="karamazov-training-code">{{ lang._('Invitation code, if you received one. Using it sends the code and the random number of this firewall to the server at once, also while sharing is off.') }}</label>
                <input type="text" class="form-control input-sm" id="karamazov-training-code" maxlength="40" autocomplete="off">
                <button type="button" class="btn btn-default btn-sm" id="btn-training-join">{{ lang._('Use code') }}</button>
            </div>
            <pre class="hidden" id="karamazov-training-report" tabindex="0"></pre>
        </div>
    </div>
</div>

<script src="{{ cache_safe('/ui/js/karamazov/karamazov-ui.js') }}"></script>
