{#
 # Copyright (C) 2026 Karamazov NGFW Contributors
 # All rights reserved.
 #}

{{ partial("OPNsense/Karamazov/karamazov_styles") }}

<div class="karamazov-page" data-karamazov-page="policy">
    <div id="karamazov-status-banner" class="alert alert-info hidden" role="status"></div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <h2>{{ lang._('Updates, rollback and self-test') }}</h2>
            <p class="text-muted">{{ lang._('Undo a bad change at four levels: the machine-learning model, the threat feeds, the Karamazov configuration files, or the whole firewall (from a VM snapshot or an OPNsense configuration backup).') }}</p>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="karamazov-cards">
                <div class="karamazov-card">
                    <h4>{{ lang._('1. Machine-learning model') }}</h4>
                    <p class="text-muted">{{ lang._('Use if the zero-day model suddenly raises many false alerts. Each model file is checksum-verified before it loads.') }}</p>
                    <div class="karamazov-card-actions">
                        <button type="button" class="btn btn-default btn-sm" id="btn-ml-rollback-prev">
                            <span class="fa fa-undo"></span> {{ lang._('Previous model') }}
                        </button>
                        <button type="button" class="btn btn-default btn-sm" id="btn-ml-rollback-default">
                            <span class="fa fa-history"></span> {{ lang._('Factory model') }}
                        </button>
                    </div>
                </div>
                <div class="karamazov-card">
                    <h4>{{ lang._('2. Threat feeds') }}</h4>
                    <p class="text-muted">
                        {{ lang._('Active feeds:') }} <strong class="karamazov-num" id="policy-feed-count">...</strong><br>
                        {{ lang._('Karamazov Suricata rules:') }} <strong class="karamazov-num" id="policy-rule-count">...</strong><br>
                        {{ lang._('Feeds update every 4 hours if Update feeds automatically is on (Dashboard). Each download is checked before it replaces the current set.') }}
                    </p>
                    <div class="karamazov-card-actions">
                        <button type="button" class="btn btn-primary btn-sm" id="btn-feeds-update">
                            <span class="fa fa-cloud-download"></span> {{ lang._('Update now') }}
                        </button>
                        <button type="button" class="btn btn-default btn-sm" id="btn-feeds-rollback">
                            <span class="fa fa-undo"></span> {{ lang._('Previous feeds') }}
                        </button>
                    </div>
                </div>
                <div class="karamazov-card">
                    <h4>{{ lang._('Self-test') }}</h4>
                    <p class="text-muted">{{ lang._('Checks that the Karamazov config files, ClamAV setup, Suricata override, ML model, compiled YARA rules and findings database are present and valid.') }}</p>
                    <div class="karamazov-card-actions">
                        <button type="button" class="btn btn-default btn-sm" id="btn-policy-selftest">
                            <span class="fa fa-stethoscope"></span> {{ lang._('Run self-test') }}
                        </button>
                    </div>
                </div>
            </div>
            <h4 class="__mt">{{ lang._('Feed status') }}</h4>
            <p class="text-muted small">{{ lang._('What each feed contributed at the last update, and the terms it is published under. "Last good copy" means the newest download failed its checks or did not arrive, so the previous entries are still in use.') }}</p>
            <div class="table-responsive">
                <table class="table table-condensed">
                    <thead>
                        <tr>
                            <th>{{ lang._('Feed') }}</th>
                            <th>{{ lang._('State') }}</th>
                            <th>{{ lang._('Entries') }}</th>
                            <th>{{ lang._('Updated') }}</th>
                            <th>{{ lang._('Licence') }}</th>
                        </tr>
                    </thead>
                    <tbody id="karamazov-feed-status">
                        <tr class="karamazov-empty-row"><td colspan="5" class="text-muted">{{ lang._('Loading...') }}</td></tr>
                    </tbody>
                </table>
            </div>
            <div class="table-responsive __mt">
                <table class="table table-condensed">
                    <thead>
                        <tr>
                            <th>{{ lang._('Check') }}</th>
                            <th>{{ lang._('Result') }}</th>
                            <th>{{ lang._('Details') }}</th>
                        </tr>
                    </thead>
                    <tbody id="karamazov-selftest-tbody">
                        <tr class="karamazov-empty-row"><td colspan="3" class="text-muted">{{ lang._('Not run yet.') }}</td></tr>
                    </tbody>
                </table>
            </div>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="karamazov-head">
                <div>
                    <h3>{{ lang._('3. Configuration snapshots') }}</h3>
                    <p class="text-muted">{{ lang._('Keeps up to 20 copies of the files Karamazov generates. Restoring puts the selected copy back after checking its checksums. It does not change config.xml or restart services, and the next Apply regenerates the files from your settings.') }}</p>
                </div>
            </div>
            <div class="karamazov-field">
                <label for="snapshot-select">{{ lang._('Saved snapshots, newest first (UTC)') }}</label>
                <select id="snapshot-select" class="form-control" disabled aria-describedby="snapshot-files"></select>
                <p class="help-block" id="snapshot-files"></p>
            </div>
            <div class="karamazov-actions-row">
                <button type="button" id="btn-snapshot-create" class="btn btn-primary btn-sm" disabled>{{ lang._('Create snapshot') }}</button>
                <button type="button" id="btn-snapshot-refresh" class="btn btn-default btn-sm" disabled>{{ lang._('Refresh') }}</button>
                <button type="button" id="btn-snapshot-restore" class="btn btn-default btn-sm" disabled>{{ lang._('Restore selected') }}</button>
            </div>
            <p id="snapshot-status" class="__mt" role="status" aria-live="polite"></p>
            <p class="karamazov-hint">{{ lang._('A restore is refused if it would change your protected networks. Level 4, restoring the whole firewall, is done from your hypervisor snapshot or an OPNsense configuration backup.') }}</p>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="karamazov-head">
                <div>
                    <h3>{{ lang._('Test a YARA rule') }}</h3>
                    <p class="text-muted">{{ lang._('Paste a rule to check that it compiles and meets the safety limits before you add it under File scanning. Rules must check the file type or use a literal of at least 4 bytes so they stay fast. Maximum 64 KiB.') }}</p>
                </div>
            </div>
            <div class="karamazov-field">
                <label for="txt-policy-yara">{{ lang._('YARA rule') }}</label>
                <textarea id="txt-policy-yara" class="form-control" rows="6" placeholder="rule example_dropper { strings: $mz = { 4D 5A } condition: $mz at 0 }"></textarea>
            </div>
            <div class="karamazov-actions-row">
                <button type="button" class="btn btn-default btn-sm" id="btn-policy-validate-yara">
                    <span class="fa fa-check-circle"></span> {{ lang._('Check rule') }}
                </button>
            </div>
            <div id="karamazov-policy-yara-result" class="alert hidden __mt" role="status"></div>
        </div>
    </div>

    <div class="content-box __mb">
        <div class="content-box-main">
            <div class="karamazov-head">
                <div>
                    <h3>{{ lang._('Block or unblock with a custom time') }}</h3>
                    <p class="text-muted">{{ lang._('Same as on the Threats page, but with any duration from 1 minute to 30 days. Protected networks are always refused.') }}</p>
                </div>
            </div>
            <form id="frm-policy-ban">
                <div class="karamazov-fields">
                    <div class="karamazov-field">
                        <label for="policy-ban-ip">{{ lang._('IP address or CIDR') }}</label>
                        <input type="text" id="policy-ban-ip" class="form-control" maxlength="49" placeholder="203.0.113.25">
                    </div>
                    <div class="karamazov-field">
                        <label for="policy-ban-ttl">{{ lang._('Duration (seconds)') }}</label>
                        <input type="number" id="policy-ban-ttl" class="form-control" min="60" max="2592000" value="900">
                    </div>
                    <div class="karamazov-field">
                        <label for="policy-ban-reason">{{ lang._('Reason (shown in logs)') }}</label>
                        <input type="text" id="policy-ban-reason" class="form-control" maxlength="128" value="manual_policy">
                    </div>
                </div>
                <div class="karamazov-actions-row">
                    <button type="button" class="btn btn-danger btn-sm" id="btn-policy-ban">
                        <span class="fa fa-ban"></span> {{ lang._('Block') }}
                    </button>
                    <button type="button" class="btn btn-default btn-sm" id="btn-policy-unban">
                        <span class="fa fa-unlock"></span> {{ lang._('Unblock') }}
                    </button>
                    <span class="text-muted small">{{ lang._('900 = 15 min, 3600 = 1 hour, 86400 = 1 day') }}</span>
                </div>
            </form>
        </div>
    </div>
</div>

<script src="{{ cache_safe('/ui/js/karamazov/karamazov-ui.js') }}"></script>
